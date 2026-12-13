//! What the dongle's screen shows, and when.
//!
//! - After power-on: "fanguard ready", for `READY_MS`.
//! - While a request waits for the button: the profile whose key would sign,
//!   the path of the file, what the button does, and a bar that fills while
//!   the button is held down. The profile is the dongle's own word on which
//!   key is asked for; the path is what the daemon said the request is
//!   about. A path too long for the screen runs through it like a ticker.
//!   A request that the dongle warns of (see `risk`) says so in a bar across
//!   the top, and that it takes a longer press.
//! - Once the request is answered: how, for `RESULT_MS`.
//! - Otherwise the panel is off, so that it does not wear.
//!
//! The firmware and the simulator call [`Screen::update`] in their loop. A
//! display that is missing or stops answering is tried again later; the
//! dongle works without it.

use crate::display::{I2cWrite, SCREEN_HEIGHT, SCREEN_WIDTH};
use crate::frame::{text_width, ticker_round, Frame};
use crate::risk::Warning;
use crate::ssd1306::Display;
use crate::{Dongle, Outcome, Status, PROFILES, WARNED_PRESS_MS};

pub const READY_MS: u64 = 5_000;
pub const RESULT_MS: u64 = 2_500;
/// After an error, the display is left alone for this long.
const RETRY_MS: u64 = 1_000;

/// The bar that fills while the button is held down grows by this many
/// pixels at a time: a full bar takes 31 small writes, not 124.
const BAR_STEP: usize = 4;
const BAR_STEPS: u64 = ((SCREEN_WIDTH - 4) / BAR_STEP) as u64;

// What the screen says of a request that it warns of.
const _: () = assert!(WARNED_PRESS_MS == 5_000);
const WARNED_HINT: &str = "Hold 5s: yes  Tap: no";

/// Where the path is written. A page of display RAM to itself, so that a
/// step of the ticker is one write.
const PATH_Y: usize = 32;
/// A path that runs as a ticker shows its start for this long first.
pub const PATH_HOLD_MS: u64 = 1_500;
/// Then it moves at this speed: some 7 characters a second.
pub const PATH_PX_PER_S: u64 = 40;
/// It moves this many pixels at a time: 20 writes a second.
const PATH_STEP: usize = 2;

// The layout below is for a 64-row panel: on a 32-row one, the lower lines
// and the bar would be clipped.
const _: () = assert!(SCREEN_HEIGHT == 64);
const _: () = assert!(PATH_Y % 8 == 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// The panel is off.
    Off,
    Ready,
    /// A request for the key of the profile with this index, with `bar` of
    /// `BAR_STEPS` steps of the bar filled and its path, if it runs as a
    /// ticker, `shift` pixels along.
    Request { profile: usize, bar: u64, shift: usize, warning: Option<Warning> },
    Result(Outcome),
}

fn profile_name(profile: usize) -> &'static str {
    PROFILES.get(profile).copied().unwrap_or("?")
}

/// Does `path` have to run as a ticker, being wider than the screen?
fn runs(path: &str) -> bool { text_width(1, path) > SCREEN_WIDTH }

/// How far along the ticker of `path` is, for a request that has waited for
/// `waited_ms`: 0 for a path that fits the screen.
fn path_shift(path: &str, waited_ms: u64) -> usize {
    if !runs(path) {
        return 0;
    }
    let moved = waited_ms.saturating_sub(PATH_HOLD_MS) * PATH_PX_PER_S / 1000;
    (moved % ticker_round(1, path) as u64) as usize / PATH_STEP * PATH_STEP
}

/// The picture of a view (blank for `View::Off`). `path` is that of the
/// request, for `View::Request`.
pub fn render(view: View, path: &str) -> Frame {
    let mut f = Frame::blank();
    match view {
        View::Off => {}
        View::Ready => {
            f.text_centred(14, 2, "fanguard");
            f.text_centred(40, 1, "ready");
        }
        View::Request { profile, bar, shift, warning } => {
            let title = match warning {
                None => "Sign with key",
                Some(Warning::ManyFiles) => "! MANY FILES ASKED !",
                Some(Warning::DeniedBefore) => "! DENIED BEFORE !",
            };
            f.text_centred(0, 1, title);
            if warning.is_some() {
                f.invert(0, 0, SCREEN_WIDTH, 8);
            }
            f.text_centred(10, 2, profile_name(profile));
            if runs(path) {
                f.ticker(PATH_Y, 1, path, shift);
            } else {
                f.text_centred(PATH_Y, 1, path);
            }
            f.text_centred(44, 1, if warning.is_some() { WARNED_HINT } else { "Hold: allow Tap: deny" });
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
    /// What the display shows, and for which request (see `Status`; 0 for
    /// none): two requests may look the same but for their paths. `None`
    /// if what it shows is not known (nothing was sent yet, or the last
    /// attempt failed).
    shown: Option<(View, u32)>,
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
        let (view, request, path) = match dongle.status(now_ms) {
            Status::Waiting { request, profile, path, warning, waited_ms, held_ms, approve_ms } => {
                self.note = None;
                let bar = held_ms.map_or(0, |held| held * BAR_STEPS / approve_ms);
                (View::Request { profile, bar, shift: path_shift(path, waited_ms), warning }, request, path)
            }
            Status::Idle => {
                self.note = self.note.filter(|&(_, until)| now_ms < until);
                (self.note.map_or(View::Off, |(view, _)| view), 0, "")
            }
        };
        let wanted = Some((view, request));
        if self.shown != wanted && now_ms >= self.retry_ms {
            let sent = match view {
                View::Off => self.display.sleep(),
                _ => self.display.show(render(view, path)),
            };
            self.shown = wanted.filter(|_| sent.is_ok());
            if sent.is_err() {
                self.retry_ms = now_ms + RETRY_MS;
            }
        }
        // Wake for whichever comes first: the note ending, or another
        // attempt at a picture that did not reach the panel.
        let pending = self.shown != wanted;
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

    const DIGEST: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const SIGN: &[u8] = b"FG2 SIGN work 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";
    /// Fits the screen, at 20 characters; the other one, at 29, does not.
    const SHORT_PATH: &str = "/home/me/.ssh/id_rsa";
    const LONG_PATH: &str = "/home/me/.config/gh/hosts.yml";

    /// `SIGN` for the work key, with the path of the file.
    fn sign(path: &str) -> Vec<u8> {
        let mut line = format!("FG2 SIGN work {DIGEST} ");
        crate::push_hex(&mut line, path.as_bytes());
        line.push('\n');
        line.into_bytes()
    }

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

    /// Is the panel on, with the picture of `view` for a request with `path`?
    fn shows(s: &Screen<Bus>, view: View, path: &str) -> bool {
        let panel = &s.bus().panel;
        let frame = render(view, path);
        panel.registers().display_on
            && (0..SCREEN_HEIGHT).all(|y| (0..SCREEN_WIDTH).all(|x| panel.pixel(x, y) == frame.get(x, y)))
    }

    /// What the panel shows, of the views without a path: a view's picture,
    /// or nothing if it is off.
    fn on_panel(s: &Screen<Bus>) -> Option<View> {
        if !s.bus().panel.registers().display_on {
            return None;
        }
        let mut views = vec![View::Ready];
        for outcome in [Outcome::Signed(0), Outcome::Signed(1), Outcome::Refused, Outcome::TimedOut, Outcome::Cancelled] {
            views.push(View::Result(outcome));
        }
        for profile in 0..PROFILES.len() {
            views.extend((0..=BAR_STEPS).map(|bar| View::Request { profile, bar, shift: 0, warning: None }));
        }
        Some(views.into_iter().find(|&view| shows(s, view, "")).expect("the panel shows none of the views"))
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
        let _ = render(View::Request { profile: PROFILES.len(), bar: 0, shift: 0, warning: None }, "");
        let _ = render(View::Result(Outcome::Signed(PROFILES.len())), "");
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
        assert_eq!(on_panel(&s), Some(View::Request { profile: 1, bar: 0, shift: 0, warning: None }));

        sample(&mut d, &mut s, &mut t, false, 100);
        sample(&mut d, &mut s, &mut t, true, 1000);
        let Some(View::Request { profile: 1, bar, shift: 0, warning: None }) = on_panel(&s) else {
            panic!("{:?}", on_panel(&s))
        };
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
    fn a_path_that_fits_the_screen_is_shown_whole_and_stays_put() {
        let (mut d, mut s) = setup(true);
        let mut t = 0;
        d.receive(&sign(SHORT_PATH), t);
        s.update(&mut d, t);
        let view = View::Request { profile: 1, bar: 0, shift: 0, warning: None };
        assert!(shows(&s, view, SHORT_PATH));
        assert!(!shows(&s, view, ""), "the path is not on the panel");

        sample(&mut d, &mut s, &mut t, false, 10_000);
        assert!(shows(&s, view, SHORT_PATH));
    }

    #[test]
    fn a_path_too_long_for_the_screen_runs_through_it_round_after_round() {
        let at = |shift| View::Request { profile: 1, bar: 0, shift, warning: None };
        let (mut d, mut s) = setup(true);
        let mut t = 0;
        d.receive(&sign(LONG_PATH), t);

        // its start, for a while
        sample(&mut d, &mut s, &mut t, false, PATH_HOLD_MS);
        assert!(shows(&s, at(0), LONG_PATH));
        assert!(!shows(&s, at(0), ""), "the path is not on the panel");

        // then it moves to the left: a second later, by PATH_PX_PER_S pixels
        sample(&mut d, &mut s, &mut t, false, 1010);
        assert_eq!(t, PATH_HOLD_MS + 1010);
        assert!(shows(&s, at(PATH_PX_PER_S as usize), LONG_PATH));

        // and once all of it and the gap have gone by, it is at its start again
        let round_ms = ticker_round(1, LONG_PATH) as u64 * 1000 / PATH_PX_PER_S;
        sample(&mut d, &mut s, &mut t, false, round_ms - 1000);
        assert_eq!(t, PATH_HOLD_MS + round_ms + 10);
        assert!(shows(&s, at(0), LONG_PATH));
    }

    #[test]
    fn a_request_that_replaces_another_shows_its_own_path() {
        let (mut d, mut s) = setup(true);
        d.receive(&sign("/a"), 0);
        s.update(&mut d, 0);
        let view = View::Request { profile: 1, bar: 0, shift: 0, warning: None };
        assert!(shows(&s, view, "/a"));

        // The next request arrives right behind the end of this one, and
        // differs from it in nothing that shows but the path.
        let mut lines = b"FG2 CANCEL\n".to_vec();
        lines.extend(sign("/b"));
        d.receive(&lines, 0);
        s.update(&mut d, 0);
        assert!(shows(&s, view, "/b"));
    }

    #[test]
    fn a_warning_is_shown_and_the_bar_takes_the_longer_press_to_fill() {
        let (mut d, mut s) = setup(true);
        let mut t = 0;
        for path in ["/a", "/b", "/c"] {
            d.receive(&sign(path), t);
            sample(&mut d, &mut s, &mut t, false, 100);
        }
        let at = |bar, warning| View::Request { profile: 1, bar, shift: 0, warning };
        assert!(shows(&s, at(0, Some(Warning::ManyFiles)), "/c"));
        assert!(!shows(&s, at(0, None), "/c"));

        // half the longer time is up: half the bar
        sample(&mut d, &mut s, &mut t, true, WARNED_PRESS_MS / 2 + 10);
        assert!(shows(&s, at(BAR_STEPS / 2, Some(Warning::ManyFiles)), "/c"));

        // let go: denied, and the next time the warning is about that
        sample(&mut d, &mut s, &mut t, false, 100);
        assert_eq!(on_panel(&s), Some(View::Result(Outcome::Refused)));
        d.receive(&sign("/c"), t);
        s.update(&mut d, t);
        assert!(shows(&s, at(0, Some(Warning::DeniedBefore)), "/c"));
    }

    #[test]
    fn the_lines_of_a_warning_fit_the_screen() {
        for line in ["! MANY FILES ASKED !", "! DENIED BEFORE !", WARNED_HINT] {
            assert!(text_width(1, line) <= SCREEN_WIDTH, "{line}");
        }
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
        assert_eq!(on_panel(&s), Some(View::Request { profile: 0, bar: 0, shift: 0, warning: None }));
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
        assert_eq!(on_panel(&s), Some(View::Request { profile: 1, bar: 0, shift: 0, warning: None }));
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
