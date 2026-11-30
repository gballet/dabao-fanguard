//! What the dongle's screen shows, and when.
//!
//! - After power-on: "fanguard ready", for `READY_MS`.
//! - While a request waits for the button: the profile whose key would sign,
//!   what the button does, and a bar that fills while the button is held
//!   down. This is the dongle's own word on which key is asked for; the host
//!   cannot make it name another.
//! - Once the request is answered: how, for `RESULT_MS`.
//! - Otherwise the panel is off, so that it does not wear.
//!
//! The firmware and the simulator call [`Screen::update`] in their loop. A
//! display that is missing or stops answering is tried again later; the
//! dongle works without it.

use crate::display::{I2cWrite, SCREEN_HEIGHT, SCREEN_WIDTH};
use crate::frame::Frame;
use crate::ssd1306::Display;
use crate::{Dongle, Outcome, Status, APPROVE_PRESS_MS, PROFILES};

pub const READY_MS: u64 = 5_000;
pub const RESULT_MS: u64 = 2_500;
/// After an error, the display is left alone for this long.
const RETRY_MS: u64 = 1_000;

/// The bar that fills while the button is held down grows by this many
/// pixels at a time: a full bar takes 31 small writes, not 124.
const BAR_STEP: usize = 4;
const BAR_STEPS: u64 = ((SCREEN_WIDTH - 4) / BAR_STEP) as u64;

// The request screen says "Hold 2 s", and the layout below is for a 64-row
// panel: on a 32-row one, the lower lines and the bar would be clipped.
const _: () = assert!(APPROVE_PRESS_MS == 2000);
const _: () = assert!(SCREEN_HEIGHT == 64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// The panel is off.
    Off,
    Ready,
    /// A request for the key of the profile with this index, with `bar` of
    /// `BAR_STEPS` steps of the bar filled.
    Request { profile: usize, bar: u64 },
    Result(Outcome),
}

fn profile_name(profile: usize) -> &'static str {
    PROFILES.get(profile).copied().unwrap_or("?")
}

/// The picture of a view (blank for `View::Off`).
pub fn render(view: View) -> Frame {
    let mut f = Frame::blank();
    match view {
        View::Off => {}
        View::Ready => {
            f.text_centred(14, 2, "fanguard");
            f.text_centred(40, 1, "ready");
        }
        View::Request { profile, bar } => {
            f.text_centred(0, 1, "Sign with key");
            f.text_centred(12, 2, profile_name(profile));
            f.text_centred(32, 1, "Hold 2 s: allow");
            f.text_centred(42, 1, "Tap: deny");
            f.outline(0, 54, SCREEN_WIDTH, 10);
            f.fill(2, 56, BAR_STEP * bar.min(BAR_STEPS) as usize, 6);
        }
        View::Result(outcome) => {
            let (title, detail) = match outcome {
                Outcome::Signed(profile) => ("SIGNED", profile_name(profile)),
                Outcome::Refused => ("DENIED", "short press"),
                Outcome::TimedOut => ("DENIED", "no press in time"),
                Outcome::Cancelled => ("DENIED", "cancelled by host"),
            };
            f.text_centred(14, 2, title);
            f.text_centred(40, 1, detail);
        }
    }
    f
}

pub struct Screen<I: I2cWrite> {
    display: Display<I>,
    /// What the display shows; `None` if that is not known (nothing was
    /// sent yet, or the last attempt failed).
    shown: Option<View>,
    /// What to show while no request is waiting, and until when.
    note: Option<(View, u64)>,
    /// No attempt before this time, after one that failed.
    retry_ms: u64,
}

impl<I: I2cWrite> Screen<I> {
    /// A screen on `bus`. Nothing is sent before the first `update`.
    pub fn new(bus: I, now_ms: u64) -> Self {
        Screen { display: Display::new(bus), shown: None, note: Some((View::Ready, now_ms + READY_MS)), retry_ms: 0 }
    }

    /// Does the display answer? (As far as the last attempt tells.)
    pub fn works(&self) -> bool { self.shown.is_some() }

    pub fn bus(&self) -> &I { self.display.bus() }

    /// Brings the display in line with the dongle. Call it after every
    /// `receive` and `tick`. Returns when to call it again at the latest
    /// though the dongle has had nothing to do, if at all: when what is
    /// shown runs out, or when a write that failed may be tried again.
    pub fn update(&mut self, dongle: &mut Dongle, now_ms: u64) -> Option<u64> {
        if let Some(outcome) = dongle.take_outcome() {
            self.note = Some((View::Result(outcome), now_ms + RESULT_MS));
        }
        let view = match dongle.status(now_ms) {
            Status::Waiting { profile, held_ms } => {
                self.note = None;
                View::Request { profile, bar: held_ms.map_or(0, |held| held * BAR_STEPS / APPROVE_PRESS_MS) }
            }
            Status::Idle => {
                self.note = self.note.filter(|&(_, until)| now_ms < until);
                self.note.map_or(View::Off, |(view, _)| view)
            }
        };
        if self.shown != Some(view) && now_ms >= self.retry_ms {
            let sent = match view {
                View::Off => self.display.sleep(),
                _ => self.display.show(render(view)),
            };
            self.shown = sent.is_ok().then_some(view);
            if sent.is_err() {
                self.retry_ms = now_ms + RETRY_MS;
            }
        }
        // Wake for whichever comes first: the note ending, or another
        // attempt at a picture that did not reach the panel.
        let pending = self.shown != Some(view);
        match (self.note, pending) {
            (Some((_, until)), true) => Some(until.min(self.retry_ms)),
            (Some((_, until)), false) => Some(until),
            (None, true) => Some(self.retry_ms),
            (None, false) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::SCREEN_HEIGHT;
    use crate::sim::ssd1306::{Nack, Ssd1306};

    const SIGN: &[u8] = b"FG2 SIGN work 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";

    /// The model of the controller, which can be unplugged.
    struct Bus {
        panel: Ssd1306,
        plugged: std::cell::Cell<bool>,
    }

    impl I2cWrite for Bus {
        type Error = Nack;

        fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), Nack> {
            if !self.plugged.get() {
                return Err(Nack { addr });
            }
            self.panel.write(addr, bytes)
        }
    }

    fn setup(plugged: bool) -> (Dongle, Screen<Bus>) {
        let bus = Bus { panel: Ssd1306::new(SCREEN_HEIGHT), plugged: plugged.into() };
        (Dongle::new([[7; 32], [8; 32]]), Screen::new(bus, 0))
    }

    /// A request for the work key that has seen the button up, 100 ms in.
    fn waiting() -> (Dongle, Screen<Bus>, u64) {
        let (mut d, mut s) = setup(true);
        let mut t = 0;
        d.receive(SIGN, t);
        sample(&mut d, &mut s, &mut t, false, 100);
        (d, s, t)
    }

    /// What the panel shows: a view's picture, or nothing if it is off.
    fn on_panel(s: &Screen<Bus>) -> Option<View> {
        let panel = &s.bus().panel;
        if !panel.registers().display_on {
            return None;
        }
        let shows = |view| {
            let frame = render(view);
            (0..SCREEN_HEIGHT).all(|y| (0..SCREEN_WIDTH).all(|x| panel.pixel(x, y) == frame.get(x, y)))
        };
        let mut views = vec![View::Ready];
        for outcome in [Outcome::Signed(0), Outcome::Signed(1), Outcome::Refused, Outcome::TimedOut, Outcome::Cancelled] {
            views.push(View::Result(outcome));
        }
        for profile in 0..PROFILES.len() {
            views.extend((0..=BAR_STEPS).map(|bar| View::Request { profile, bar }));
        }
        Some(views.into_iter().find(|&view| shows(view)).expect("the panel shows none of the views"))
    }

    /// Samples the button every 10 ms for `ms`, as the firmware does.
    fn sample(d: &mut Dongle, s: &mut Screen<Bus>, t: &mut u64, down: bool, ms: u64) -> String {
        let mut out = String::new();
        let end = *t + ms;
        while *t < end {
            out += &d.tick(down, *t);
            s.update(d, *t);
            *t += 10;
        }
        out
    }

    #[test]
    fn an_unknown_profile_does_not_panic_when_rendered() {
        let _ = render(View::Request { profile: PROFILES.len(), bar: 0 });
        let _ = render(View::Result(Outcome::Signed(PROFILES.len())));
    }

    #[test]
    fn ready_after_power_on_then_off() {
        let (mut d, mut s) = setup(true);
        assert_eq!(s.update(&mut d, 0), Some(READY_MS));
        assert_eq!(on_panel(&s), Some(View::Ready));
        assert_eq!(s.update(&mut d, READY_MS - 1), Some(READY_MS));
        assert_eq!(on_panel(&s), Some(View::Ready));
        // nothing more to wait for once the panel is off
        assert_eq!(s.update(&mut d, READY_MS), None);
        assert_eq!(on_panel(&s), None);
    }

    #[test]
    fn a_request_names_its_profile_and_the_bar_fills_while_the_button_is_held() {
        let (mut d, mut s) = setup(true);
        s.update(&mut d, READY_MS);
        let mut t = READY_MS + 1000;
        d.receive(SIGN, t);
        assert_eq!(s.update(&mut d, t), None);
        assert_eq!(on_panel(&s), Some(View::Request { profile: 1, bar: 0 }));

        sample(&mut d, &mut s, &mut t, false, 100);
        sample(&mut d, &mut s, &mut t, true, 1000);
        let Some(View::Request { profile: 1, bar }) = on_panel(&s) else { panic!("{:?}", on_panel(&s)) };
        assert!((BAR_STEPS / 2 - 1..=BAR_STEPS / 2).contains(&bar), "bar at {bar} of {BAR_STEPS} after half the time");

        let reply = sample(&mut d, &mut s, &mut t, true, 1100);
        assert!(reply.starts_with("FG2 SIG "));
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Signed(1))));

        // the result stays for a while, then the panel goes off
        let until = s.update(&mut d, t).expect("a time to come back at");
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Signed(1))));
        assert_eq!(s.update(&mut d, until), None);
        assert_eq!(on_panel(&s), None);
    }

    #[test]
    fn a_denial_says_why() {
        let (mut d, mut s, mut t) = waiting();
        sample(&mut d, &mut s, &mut t, true, 300);
        sample(&mut d, &mut s, &mut t, false, 100);
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Refused)));

        let (mut d, mut s, t) = waiting();
        d.receive(b"FG2 CANCEL\n", t);
        s.update(&mut d, t);
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Cancelled)));

        let (mut d, mut s, mut t) = waiting();
        t += crate::ARM_TIMEOUT_MS;
        sample(&mut d, &mut s, &mut t, false, 10);
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::TimedOut)));
    }

    #[test]
    fn a_new_request_takes_the_place_of_a_result() {
        let (mut d, mut s, t) = waiting();
        d.receive(b"FG2 CANCEL\n", t);
        s.update(&mut d, t);
        d.receive(b"FG2 SIGN personal ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n", t);
        s.update(&mut d, t);
        assert_eq!(on_panel(&s), Some(View::Request { profile: 0, bar: 0 }));
    }

    #[test]
    fn the_dongle_works_without_a_display_which_is_used_once_it_is_there() {
        let (mut d, mut s) = setup(false);
        let mut t = 0;
        s.update(&mut d, t);
        assert!(!s.works());
        d.receive(SIGN, t);
        sample(&mut d, &mut s, &mut t, false, 100);
        let reply = sample(&mut d, &mut s, &mut t, true, 2100);
        assert!(reply.starts_with("FG2 SIG "));
        assert!(!s.works());

        s.bus().plugged.set(true);
        t += RETRY_MS;
        d.receive(SIGN, t);
        s.update(&mut d, t);
        assert!(s.works());
        assert_eq!(on_panel(&s), Some(View::Request { profile: 1, bar: 0 }));
    }

    #[test]
    fn a_failed_draw_is_retried_before_the_note_ends() {
        let (mut d, mut s) = setup(false);
        assert_eq!(s.update(&mut d, 0), Some(RETRY_MS));
        assert!(!s.works());

        s.bus().plugged.set(true);
        assert_eq!(s.update(&mut d, RETRY_MS - 1), Some(RETRY_MS));
        assert!(!s.works());
        assert_eq!(s.update(&mut d, RETRY_MS), Some(READY_MS));
        assert!(s.works());
        assert_eq!(on_panel(&s), Some(View::Ready));
    }

    #[test]
    fn a_failed_result_draw_is_retried_before_the_result_ends() {
        let (mut d, mut s) = setup(true);
        s.update(&mut d, 0);
        d.receive(SIGN, 100);
        s.update(&mut d, 100);
        d.receive(b"FG2 CANCEL\n", 200);

        s.bus().plugged.set(false);
        assert_eq!(s.update(&mut d, 200), Some(200 + RETRY_MS));
        assert!(!s.works());

        s.bus().plugged.set(true);
        assert_eq!(s.update(&mut d, 200 + RETRY_MS), Some(200 + RESULT_MS));
        assert!(s.works());
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Cancelled)));
    }

    #[test]
    fn a_failed_sleep_is_retried_while_idle() {
        let (mut d, mut s) = setup(true);
        assert_eq!(s.update(&mut d, 0), Some(READY_MS));

        s.bus().plugged.set(false);
        assert_eq!(s.update(&mut d, READY_MS), Some(READY_MS + RETRY_MS));

        s.bus().plugged.set(true);
        assert_eq!(s.update(&mut d, READY_MS + RETRY_MS), None);
        assert_eq!(on_panel(&s), None);
    }
}
