//! The fanguard dongle without its hardware: the serial protocol, the button
//! logic and the signature. The firmware (`fanguard-dongle`) feeds it bytes
//! from USB serial and samples of the button pin; the simulator
//! (`fanguard-dongle-sim`) feeds it stdin and a file. Both run this code.
//!
//! The dongle holds one key per profile (`PROFILES`). The host names the
//! profile whose key is to sign; the dongle keeps no other state about
//! profiles.
//!
//! Protocol: ASCII lines ending in '\n' ('\r' is ignored).
//!
//! ```text
//! host -> dongle                        dongle -> host
//! FG2 PUBKEY <profile>                  FG2 PUBKEY <profile> <pubkey>
//! FG2 SIGN <profile> <digest> [<path>]  FG2 ARMED <digest>
//!   ... button held down ...            FG2 SIG <digest> <signature>
//!   ... or pressed briefly ...          FG2 DENY <digest> button
//!   ... or not touched in time          FG2 DENY <digest> timeout
//! FG2 CANCEL                            FG2 DENY <digest> cancelled
//! anything else                         FG2 ERR <reason>
//! ```
//!
//! `<digest>` is the SHA-256 of the daemon's request (64 hex digits).
//! `<path>` is the path of the file that the request is about, as hex, at
//! most `MAX_PATH` bytes of it; a `SIGN` without one has the empty path. The
//! dongle shows the path on its screen while the request waits.
//!
//! The signature is Ed25519 over `CONTEXT || digest || path`, with the key of
//! the profile that `SIGN` named. The fixed context means these keys can
//! never sign anything but a fanguard approval. The path means that a
//! signature approves the file that the screen showed and no other: the
//! daemon checks it against the path it sent. What the dongle cannot tell is
//! whether the digest is of a request for that file, or whether that file is
//! the one being opened: for both it takes the daemon's word.
//!
//! The button answers one request per press. Holding it down for
//! `APPROVE_PRESS_MS` approves: the dongle signs. Letting go sooner denies.
//! A request that the dongle warns of (see `risk`) takes `WARNED_PRESS_MS`.
//! The press must start after the request arrived: a button that is already
//! down when `SIGN` comes in means nothing, neither while it stays down nor
//! when it comes up; it counts once it has been released and pressed again.

use std::time::Duration;

use ed25519_compact::{KeyPair, Seed};

use crate::risk::{History, Warning};

/// Prefix of every signed message.
pub const CONTEXT: &[u8] = b"fanguard-approval-v1\0";
pub const DIGEST_LEN: usize = 32;
/// The profiles, in the order of their key seeds.
pub const PROFILES: [&str; 2] = ["personal", "work"];
/// The button must be held down for this long to approve.
pub const APPROVE_PRESS_MS: u64 = 2000;
/// The same, for a request that the dongle warns of.
pub const WARNED_PRESS_MS: u64 = 5000;
/// A change of the button's pin counts once it has lasted this long, so that
/// contact bounce neither starts nor ends a press.
pub const DEBOUNCE_MS: u64 = 30;
/// A request the host never cancels is dropped after this long.
pub const ARM_TIMEOUT_MS: u64 = 120_000;
/// Longest line accepted from the host; the rest of an overlong line is
/// discarded. Room for a `SIGN` with a path of `MAX_PATH` bytes. The daemon
/// writes commands of up to `FG_DONGLE_CMD_MAX` bytes (src/fanguard.h),
/// which must not be more than this.
pub const MAX_LINE: usize = 512;
/// The most of a path that `SIGN` may carry; must match the daemon
/// (`FG_DONGLE_PATH_MAX`).
pub const MAX_PATH: usize = 200;
// "FG2 SIGN <profile> <digest> <path>\n", with the daemon's longest profile
// name (FG_PROFILE_MAX) and each byte of digest and path as two hex digits.
const _: () = assert!(MAX_LINE >= "FG2 SIGN ".len() + 16 + 1 + 2 * DIGEST_LEN + 1 + 2 * MAX_PATH + 1);

struct Armed {
    /// Which request this is, of those the dongle has had: see `Status`.
    request: u32,
    /// Index of the profile whose key is to sign.
    profile: usize,
    digest: [u8; DIGEST_LEN],
    /// The path as `SIGN` gave it, which the signature covers; empty if it
    /// gave none.
    path: Vec<u8>,
    /// The path as the screen shows it, in printable ASCII.
    shown: String,
    /// What the screen warns of, if anything.
    warning: Option<Warning>,
    since_ms: u64,
    deadline_ms: u64,
    /// The button is down, bounce filtered out. Taken to be down when the
    /// request arrives, so that it has to be seen up before a press counts.
    down: bool,
    /// Since when the pin has read the opposite of `down`, if it does now.
    changed_ms: Option<u64>,
    /// When the press that will answer the request started.
    pressed_ms: Option<u64>,
}

/// What the dongle is doing, for the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status<'a> {
    Idle,
    /// A request is waiting for the button.
    Waiting {
        /// Differs from one request to the next, so that two requests are
        /// told apart even if all else about them is the same.
        request: u32,
        /// Index of the profile whose key is asked for.
        profile: usize,
        /// The path of the file, in printable ASCII; empty if not known.
        path: &'a str,
        /// What to warn of, if anything.
        warning: Option<Warning>,
        /// How long the request has been waiting.
        waited_ms: u64,
        /// How long the press that will answer it has lasted, if one is
        /// under way.
        held_ms: Option<u64>,
        /// How long it must last to approve.
        approve_ms: u64,
    },
}

/// How a request ended, for the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Signed with the key of the profile with this index.
    Signed(usize),
    /// The button was let go before the time to approve was up.
    Refused,
    TimedOut,
    /// The host took the request back.
    Cancelled,
}

pub struct Dongle {
    keys: [KeyPair; PROFILES.len()],
    line: Vec<u8>,
    /// The current line is too long; drop bytes until the next newline.
    overflow: bool,
    armed: Option<Armed>,
    history: History,
    /// How many requests have been armed.
    requests: u32,
    /// How the last request ended, until `take_outcome` fetches it.
    outcome: Option<Outcome>,
}

impl Dongle {
    /// `seeds`: the key seed of each profile, in the order of `PROFILES`.
    pub fn new(seeds: [[u8; 32]; PROFILES.len()]) -> Self {
        Dongle {
            keys: seeds.map(|seed| KeyPair::from_seed(Seed::new(seed))),
            line: Vec::with_capacity(MAX_LINE),
            overflow: false,
            armed: None,
            history: History::default(),
            requests: 0,
            outcome: None,
        }
    }

    pub fn public_key(&self, profile: usize) -> [u8; 32] { *self.keys[profile].pk }

    /// A request is waiting for the button; call `tick` regularly.
    pub fn is_armed(&self) -> bool { self.armed.is_some() }

    pub fn status(&self, now_ms: u64) -> Status<'_> {
        match &self.armed {
            None => Status::Idle,
            Some(a) => Status::Waiting {
                request: a.request,
                profile: a.profile,
                path: &a.shown,
                warning: a.warning,
                waited_ms: now_ms.saturating_sub(a.since_ms),
                held_ms: a.pressed_ms.map(|since| now_ms.saturating_sub(since)),
                approve_ms: approve_ms(a.warning),
            },
        }
    }

    /// How the last request ended, once: `None` if that was fetched already
    /// or another request has replaced it.
    pub fn take_outcome(&mut self) -> Option<Outcome> { self.outcome.take() }

    /// Takes bytes received from the host and returns the bytes to send back.
    pub fn receive(&mut self, bytes: &[u8], now_ms: u64) -> String {
        let mut out = String::new();
        for &b in bytes {
            match b {
                b'\n' => {
                    if self.overflow {
                        out.push_str("FG2 ERR line too long\n");
                    } else if !self.line.is_empty() {
                        let line = core::mem::take(&mut self.line);
                        self.command(&line, now_ms, &mut out);
                    }
                    self.line.clear();
                    self.overflow = false;
                }
                b'\r' => {}
                _ if self.overflow => {}
                _ if self.line.len() == MAX_LINE => self.overflow = true,
                _ => self.line.push(b),
            }
        }
        out
    }

    /// Takes one sample of the button and returns the bytes to send, if any.
    pub fn tick(&mut self, pressed: bool, now_ms: u64) -> String {
        let mut out = String::new();
        let Some(armed) = self.armed.as_mut() else { return out };
        if now_ms >= armed.deadline_ms {
            deny(&mut out, &armed.digest, "timeout");
            self.history.ended(now_ms);
            self.armed = None;
            self.outcome = Some(Outcome::TimedOut);
            return out;
        }
        if pressed == armed.down {
            armed.changed_ms = None;
        } else {
            let since = *armed.changed_ms.get_or_insert(now_ms);
            if now_ms - since >= DEBOUNCE_MS {
                armed.down = pressed;
                armed.changed_ms = None;
                if pressed {
                    armed.pressed_ms = Some(since);
                } else if armed.pressed_ms.is_some() {
                    // let go before the time to approve was up
                    deny(&mut out, &armed.digest, "button");
                    self.history.ended(now_ms);
                    self.history.denied(&armed.path, now_ms);
                    self.armed = None;
                    self.outcome = Some(Outcome::Refused);
                    return out;
                }
            }
        }
        // `pressed`, too: time during which the button may already be coming
        // up does not count towards an approval.
        if pressed && armed.pressed_ms.is_some_and(|since| now_ms - since >= approve_ms(armed.warning)) {
            let mut msg = Vec::with_capacity(CONTEXT.len() + DIGEST_LEN + armed.path.len());
            msg.extend_from_slice(CONTEXT);
            msg.extend_from_slice(&armed.digest);
            msg.extend_from_slice(&armed.path);
            let sig = self.keys[armed.profile].sk.sign(msg, None);
            out.push_str("FG2 SIG ");
            push_hex(&mut out, &armed.digest);
            out.push(' ');
            push_hex(&mut out, &sig[..]);
            out.push('\n');
            self.history.ended(now_ms);
            self.outcome = Some(Outcome::Signed(armed.profile));
            self.armed = None;
        }
        out
    }

    fn command(&mut self, line: &[u8], now_ms: u64, out: &mut String) {
        let Ok(line) = core::str::from_utf8(line) else {
            out.push_str("FG2 ERR not ascii\n");
            return;
        };
        let mut words = line.split(' ').filter(|w| !w.is_empty());
        if words.next() != Some("FG2") {
            out.push_str("FG2 ERR unknown protocol\n");
            return;
        }
        let profile = |name: &str| PROFILES.iter().position(|p| *p == name);
        match (words.next(), words.next(), words.next(), words.next(), words.next()) {
            (Some("PUBKEY"), Some(name), None, None, None) => match profile(name) {
                Some(p) => {
                    out.push_str("FG2 PUBKEY ");
                    out.push_str(name);
                    out.push(' ');
                    push_hex(out, &self.public_key(p));
                    out.push('\n');
                }
                None => out.push_str("FG2 ERR unknown profile\n"),
            },
            (Some("SIGN"), Some(name), Some(hex), path, None) => {
                let (Some(p), Some(digest)) = (profile(name), parse_hex::<DIGEST_LEN>(hex)) else {
                    out.push_str("FG2 ERR bad profile or digest\n");
                    return;
                };
                let Some(path) = path.map_or(Some(Vec::new()), parse_path) else {
                    out.push_str("FG2 ERR bad path\n");
                    return;
                };
                match &self.armed {
                    // The host repeats SIGN until it sees ARMED; keep the state.
                    // With another path it is another request: that path is
                    // what would be shown and signed.
                    Some(a) if a.profile == p && a.digest == digest && a.path == path => {}
                    other => {
                        if let Some(old) = other {
                            deny(out, &old.digest, "replaced");
                            self.history.ended(now_ms);
                        }
                        self.outcome = None;
                        self.requests = self.requests.wrapping_add(1);
                        self.armed = Some(Armed {
                            request: self.requests,
                            profile: p,
                            digest,
                            shown: printable(&path),
                            warning: self.history.asked(&path, now_ms),
                            path,
                            since_ms: now_ms,
                            deadline_ms: now_ms + ARM_TIMEOUT_MS,
                            down: true,
                            changed_ms: None,
                            pressed_ms: None,
                        });
                    }
                }
                out.push_str("FG2 ARMED ");
                push_hex(out, &digest);
                out.push('\n');
            }
            (Some("CANCEL"), None, None, None, None) => match self.armed.take() {
                Some(a) => {
                    deny(out, &a.digest, "cancelled");
                    self.history.ended(now_ms);
                    self.outcome = Some(Outcome::Cancelled);
                }
                None => out.push_str("FG2 ERR nothing to cancel\n"),
            },
            _ => out.push_str("FG2 ERR unknown command\n"),
        }
    }
}

/// How long the button must be held down to approve.
fn approve_ms(warning: Option<Warning>) -> u64 {
    if warning.is_some() { WARNED_PRESS_MS } else { APPROVE_PRESS_MS }
}

/// How long a loop may wait before it must call `tick` and the screen's
/// `update` again: one button sample while a request is waiting, otherwise
/// until the screen's deadline, or until the host sends something.
pub fn next_wait(dongle: &Dongle, now_ms: u64, wake_ms: Option<u64>, sample: Duration) -> Option<Duration> {
    if dongle.is_armed() {
        Some(sample)
    } else {
        wake_ms.map(|at_ms| Duration::from_millis(at_ms.saturating_sub(now_ms)))
    }
}

/// The path that `SIGN` carries as hex. `None` if it is not hex, or of more
/// than `MAX_PATH` bytes.
fn parse_path(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.as_bytes();
    if hex.len() % 2 != 0 || hex.len() > 2 * MAX_PATH {
        return None;
    }
    hex.chunks_exact(2)
        .map(|pair| Some(((pair[0] as char).to_digit(16)? << 4 | (pair[1] as char).to_digit(16)?) as u8))
        .collect()
}

/// A path as the screen shows it: bytes other than printable ASCII become '?'.
fn printable(path: &[u8]) -> String {
    path.iter().map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '?' }).collect()
}

fn deny(out: &mut String, digest: &[u8; DIGEST_LEN], reason: &str) {
    out.push_str("FG2 DENY ");
    push_hex(out, digest);
    out.push(' ');
    out.push_str(reason);
    out.push('\n');
}

pub fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
}

/// Decodes exactly `N` bytes of hex (either case); `None` on any other input.
pub fn parse_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let hex = hex.as_bytes();
    if hex.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        *o = (hi << 4 | lo) as u8;
    }
    Some(out)
}

/// The screen: the I2C interface to it, the picture, the controller's driver
/// and what is shown when. `risk` decides which requests it warns of.
pub mod display;
pub mod frame;
pub mod risk;
pub mod screen;
pub mod ssd1306;
/// Models of the board's hardware, for the simulator and the tests; never
/// built into the firmware.
#[cfg(any(test, feature = "sim"))]
pub mod sim;

#[cfg(test)]
mod tests {
    use ed25519_compact::{PublicKey, Signature};

    use super::*;

    const SEEDS: [[u8; 32]; 2] = [[7; 32], [8; 32]];
    const D1: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const D2: &str = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// A request armed at time 0.
    fn armed(profile: &str, digest: &str) -> Dongle {
        let mut d = Dongle::new(SEEDS);
        let reply = d.receive(format!("FG2 SIGN {profile} {digest}\n").as_bytes(), 0);
        assert_eq!(reply, format!("FG2 ARMED {digest}\n"));
        d
    }

    /// Samples the button every 10 ms, as the firmware does, for `ms` from
    /// `*t` on. Returns what the dongle said.
    fn sample(d: &mut Dongle, t: &mut u64, down: bool, ms: u64) -> String {
        let mut out = String::new();
        let end = *t + ms;
        while *t < end {
            out += &d.tick(down, *t);
            *t += 10;
        }
        out
    }

    /// The button up, then down for `held_ms` from about `t`, then up again.
    fn press(d: &mut Dongle, t: u64, held_ms: u64) -> String {
        let mut t = t;
        sample(d, &mut t, false, 50) + &sample(d, &mut t, true, held_ms) + &sample(d, &mut t, false, 50)
    }

    /// A press long enough to approve.
    fn hold(d: &mut Dongle, t: u64) -> String { press(d, t, APPROVE_PRESS_MS + 100) }

    /// A short press.
    fn tap(d: &mut Dongle, t: u64) -> String { press(d, t, 200) }

    #[test]
    fn the_loop_waits_for_the_button_or_the_screen() {
        let mut d = Dongle::new(SEEDS);
        let sample = Duration::from_millis(10);
        assert_eq!(next_wait(&d, 40, Some(100), sample), Some(Duration::from_millis(60)));
        assert_eq!(next_wait(&d, 40, None, sample), None);

        d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), 0);
        assert_eq!(next_wait(&d, 40, Some(100), sample), Some(sample));
    }

    #[test]
    fn sign_may_carry_the_path_to_show() {
        // "/a b", then bytes that are not printable ASCII
        let mut d = Dongle::new(SEEDS);
        let reply = d.receive(format!("FG2 SIGN work {D1} 2f612062c3a90a\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 ARMED {D1}\n"));
        let Status::Waiting { profile: 1, path: "/a b???", waited_ms: 15, held_ms: None, .. } = d.status(20) else {
            panic!("{:?}", d.status(20));
        };

        // as long as it may be
        let mut d = Dongle::new(SEEDS);
        let reply = d.receive(format!("FG2 SIGN work {D1} {}\n", "61".repeat(MAX_PATH)).as_bytes(), 0);
        assert_eq!(reply, format!("FG2 ARMED {D1}\n"));

        // without one, as older daemons ask
        let mut d = Dongle::new(SEEDS);
        d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), 0);
        assert!(matches!(d.status(0), Status::Waiting { path: "", .. }));

        for bad in ["2f6", "2fzz", &"61".repeat(MAX_PATH + 1)] {
            let mut d = Dongle::new(SEEDS);
            assert_eq!(d.receive(format!("FG2 SIGN work {D1} {bad}\n").as_bytes(), 0), "FG2 ERR bad path\n");
            assert!(!d.is_armed());
        }
    }

    /// Does `reply` hold a signature for `digest` and `path` by the key of
    /// this profile?
    fn verify_path(d: &Dongle, profile: usize, digest: &str, path: &[u8], reply: &str, context: &[u8]) -> bool {
        let sig_hex = reply.strip_prefix(&format!("FG2 SIG {digest} ")).unwrap().trim_end();
        let sig = Signature::from_slice(&parse_hex::<64>(sig_hex).unwrap()).unwrap();
        let mut msg = context.to_vec();
        msg.extend_from_slice(&parse_hex::<32>(digest).unwrap());
        msg.extend_from_slice(path);
        PublicKey::new(d.public_key(profile)).verify(&msg, &sig).is_ok()
    }

    /// The same, for a request without a path.
    fn verify(d: &Dongle, profile: usize, digest: &str, reply: &str, context: &[u8]) -> bool {
        verify_path(d, profile, digest, b"", reply, context)
    }

    #[test]
    fn the_signature_covers_the_path() {
        // "/a b", then a byte that the screen shows as '?': the bytes are signed
        let mut d = Dongle::new(SEEDS);
        d.receive(format!("FG2 SIGN personal {D1} 2f612062ff\n").as_bytes(), 0);
        let reply = hold(&mut d, 10);
        assert!(verify_path(&d, 0, D1, b"/a b\xff", &reply, CONTEXT));
        // not what is shown, another path, or none
        for other in [&b"/a b?"[..], b"/a c\xff", b""] {
            assert!(!verify_path(&d, 0, D1, other, &reply, CONTEXT));
        }
    }

    #[test]
    fn signature_verifies_over_context_and_digest() {
        let mut d = armed("personal", D1);
        let reply = hold(&mut d, 10);
        assert!(verify(&d, 0, D1, &reply, CONTEXT));
        // the bare digest, without the context, must not verify
        assert!(!verify(&d, 0, D1, &reply, b""));
    }

    #[test]
    fn each_profile_signs_with_its_own_key() {
        let mut p = armed("personal", D1);
        let reply = hold(&mut p, 10);
        assert!(verify(&p, 0, D1, &reply, CONTEXT));
        assert!(!verify(&p, 1, D1, &reply, CONTEXT));

        let mut w = armed("work", D1);
        let reply = hold(&mut w, 10);
        assert!(verify(&w, 1, D1, &reply, CONTEXT));
        assert!(!verify(&w, 0, D1, &reply, CONTEXT));
    }

    /// The same vector is checked by the daemon's tests (src/dongle.zig), so
    /// both sides agree on the key, the context and the encoding.
    #[test]
    fn known_answer() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 PUBKEY personal\n", 0), format!("FG2 PUBKEY personal {KAT_PUBKEY}\n"));
        assert_eq!(hold(&mut d, 10), format!("FG2 SIG {D1} {KAT_SIG}\n"));

        // with the path /home/me/.ssh/id_ed25519
        let mut d = Dongle::new(SEEDS);
        d.receive(format!("FG2 SIGN personal {D1} {KAT_PATH}\n").as_bytes(), 0);
        assert_eq!(hold(&mut d, 10), format!("FG2 SIG {D1} {KAT_PATH_SIG}\n"));
    }
    const KAT_PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const KAT_SIG: &str = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8\
                           0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
    const KAT_PATH: &str = "2f686f6d652f6d652f2e7373682f69645f65643235353139";
    const KAT_PATH_SIG: &str = "a95c1fd405f8db78773a0c902ca4b392cb23979c42ed35dfef9cd16cdf169e6e\
                                dd09d96e900dbb9d1bc6240b0a704f108cc0756073db4f599c993511df281b05";

    /// Asks for a signature for this file, with a digest of its own.
    fn ask(d: &mut Dongle, path: &str, t: u64) {
        let mut line = format!("FG2 SIGN personal {D1} ");
        push_hex(&mut line, path.as_bytes());
        line.push('\n');
        assert!(d.receive(line.as_bytes(), t).ends_with(&format!("FG2 ARMED {D1}\n")));
    }

    fn warning(d: &Dongle) -> Option<Warning> {
        let Status::Waiting { warning, approve_ms, .. } = d.status(0) else { panic!("no request is waiting") };
        assert_eq!(approve_ms, if warning.is_some() { WARNED_PRESS_MS } else { APPROVE_PRESS_MS });
        warning
    }

    #[test]
    fn the_third_file_in_a_row_takes_a_longer_press() {
        let mut d = Dongle::new(SEEDS);
        let mut t = 0;
        for path in ["/a", "/b"] {
            ask(&mut d, path, t);
            assert_eq!(warning(&d), None);
            assert!(hold(&mut d, t).starts_with("FG2 SIG "));
            t += 3_000;
        }
        ask(&mut d, "/c", t);
        assert_eq!(warning(&d), Some(Warning::ManyFiles));
        // the host repeating itself changes nothing
        ask(&mut d, "/c", t);
        assert_eq!(warning(&d), Some(Warning::ManyFiles));
        // the usual press is too short now, and so denies
        assert_eq!(press(&mut d, t, WARNED_PRESS_MS - 10), format!("FG2 DENY {D1} button\n"));

        t += 6_000;
        ask(&mut d, "/d", t);
        assert_eq!(warning(&d), Some(Warning::ManyFiles));
        let reply = press(&mut d, t, WARNED_PRESS_MS + 100);
        assert!(verify_path(&d, 0, D1, b"/d", &reply, CONTEXT));
    }

    #[test]
    fn files_that_the_host_takes_back_or_replaces_count_as_well() {
        let mut d = Dongle::new(SEEDS);
        ask(&mut d, "/a", 0);
        d.receive(b"FG2 CANCEL\n", 60_000);
        ask(&mut d, "/b", 60_001);
        ask(&mut d, "/c", 110_000);
        assert_eq!(warning(&d), Some(Warning::ManyFiles));
        // one that timed out, too: the run goes on from its end
        d.tick(false, 110_000 + ARM_TIMEOUT_MS);
        ask(&mut d, "/d", 110_001 + ARM_TIMEOUT_MS);
        assert_eq!(warning(&d), Some(Warning::ManyFiles));
    }

    #[test]
    fn a_file_denied_with_the_button_takes_a_longer_press() {
        let mut d = Dongle::new(SEEDS);
        ask(&mut d, "/a", 0);
        assert!(tap(&mut d, 0).starts_with("FG2 DENY "));
        ask(&mut d, "/b", 1_000);
        assert_eq!(warning(&d), None);
        ask(&mut d, "/a", 1_100);
        assert_eq!(warning(&d), Some(Warning::DeniedBefore));
        assert!(hold(&mut d, 1_100).starts_with("FG2 DENY "));

        // the host giving up is not the user denying
        let mut d = Dongle::new(SEEDS);
        ask(&mut d, "/a", 0);
        d.receive(b"FG2 CANCEL\n", 100);
        ask(&mut d, "/a", 200);
        assert_eq!(warning(&d), None);
    }

    #[test]
    fn a_short_press_denies() {
        let mut d = armed("personal", D1);
        assert_eq!(tap(&mut d, 10), format!("FG2 DENY {D1} button\n"));
        assert!(!d.is_armed());
        // the request is answered: holding the button now signs nothing
        assert_eq!(hold(&mut d, 1000), "");
    }

    #[test]
    fn letting_go_just_before_the_time_is_up_denies() {
        let mut d = armed("personal", D1);
        assert_eq!(press(&mut d, 10, APPROVE_PRESS_MS - 10), format!("FG2 DENY {D1} button\n"));

        let mut d = armed("personal", D1);
        assert!(press(&mut d, 10, APPROVE_PRESS_MS + 10).starts_with("FG2 SIG "));
    }

    #[test]
    fn the_signature_comes_while_the_button_is_still_down() {
        let mut d = armed("personal", D1);
        let mut t = 10;
        assert_eq!(sample(&mut d, &mut t, false, 50), "");
        assert_eq!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS), "");
        assert!(sample(&mut d, &mut t, true, 20).starts_with("FG2 SIG "));
    }

    #[test]
    fn one_press_answers_one_request() {
        let mut d = armed("personal", D1);
        let mut t = 10;
        sample(&mut d, &mut t, false, 50);
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS + 100).starts_with("FG2 SIG "));
        assert!(!d.is_armed());

        // The next request arrives while the button is still down from that
        // press: neither holding on nor letting go answers it.
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), t);
        assert_eq!(reply, format!("FG2 ARMED {D2}\n"));
        assert_eq!(sample(&mut d, &mut t, true, 2 * APPROVE_PRESS_MS), "");
        assert_eq!(sample(&mut d, &mut t, false, 100), "");
        assert!(d.is_armed());
        assert!(hold(&mut d, t).starts_with(&format!("FG2 SIG {D2} ")));
    }

    #[test]
    fn button_held_before_the_request_does_not_count() {
        let mut d = armed("personal", D1);
        let mut t = 0;
        assert_eq!(sample(&mut d, &mut t, true, 2 * APPROVE_PRESS_MS), "");
        assert_eq!(sample(&mut d, &mut t, false, 100), "");
        assert_eq!(tap(&mut d, t), format!("FG2 DENY {D1} button\n"));
    }

    #[test]
    fn contact_bounce_neither_starts_nor_ends_a_press() {
        // down for less than the debounce time: not a press, so not a denial
        let mut d = armed("personal", D1);
        assert_eq!(press(&mut d, 10, DEBOUNCE_MS - 10), "");
        assert!(d.is_armed());

        // up for less than the debounce time during a hold: still one press
        let mut d = armed("personal", D1);
        let mut t = 10;
        let mut out = sample(&mut d, &mut t, false, 50);
        out += &sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2);
        out += &sample(&mut d, &mut t, false, DEBOUNCE_MS - 10);
        assert_eq!(out, "");
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2).starts_with("FG2 SIG "));
    }

    #[test]
    fn cancel_timeout_and_replace_deny() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 CANCEL\n", 5), format!("FG2 DENY {D1} cancelled\n"));
        assert_eq!(hold(&mut d, 10), "");

        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, ARM_TIMEOUT_MS), format!("FG2 DENY {D1} timeout\n"));
        assert_eq!(hold(&mut d, ARM_TIMEOUT_MS + 10), "");

        let mut d = armed("personal", D1);
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D2}\n"));
        assert!(hold(&mut d, 10).starts_with(&format!("FG2 SIG {D2} ")));

        // the same request for another profile: that profile's key signs
        let mut d = armed("personal", D1);
        let reply = d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D1}\n"));
        let reply = hold(&mut d, 10);
        assert!(verify(&d, 1, D1, &reply, CONTEXT));

        // the same request with another path: that path is shown and signed
        let mut d = Dongle::new(SEEDS);
        d.receive(format!("FG2 SIGN personal {D1} 2f61\n").as_bytes(), 0);
        let reply = d.receive(format!("FG2 SIGN personal {D1} 2f62\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D1}\n"));
        assert!(matches!(d.status(5), Status::Waiting { path: "/b", .. }));
        let reply = hold(&mut d, 10);
        assert!(verify_path(&d, 0, D1, b"/b", &reply, CONTEXT));
    }

    #[test]
    fn repeated_sign_keeps_the_press_in_progress() {
        let mut d = armed("personal", D1);
        let mut t = 10;
        sample(&mut d, &mut t, false, 50);
        assert_eq!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2), "");
        let again = d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), t);
        assert_eq!(again, format!("FG2 ARMED {D1}\n"));
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2 + 20).starts_with("FG2 SIG "));
    }

    #[test]
    fn input_arrives_in_pieces_with_cr_and_blank_lines() {
        let mut d = Dongle::new(SEEDS);
        assert_eq!(d.receive(b"\r\n\nFG2 PUB", 0), "");
        assert_eq!(
            d.receive(b"KEY personal\r\nFG2 CANCEL\n", 0),
            format!("FG2 PUBKEY personal {KAT_PUBKEY}\nFG2 ERR nothing to cancel\n")
        );
    }

    #[test]
    fn bad_input_is_refused() {
        let mut d = Dongle::new(SEEDS);
        assert_eq!(d.receive(b"AT+GCAP\n", 0), "FG2 ERR unknown protocol\n");
        assert_eq!(d.receive(b"FG1 PUBKEY\n", 0), "FG2 ERR unknown protocol\n");
        assert_eq!(d.receive(b"FG2 PUBKEY\n", 0), "FG2 ERR unknown command\n");
        assert_eq!(d.receive(b"FG2 PUBKEY boss\n", 0), "FG2 ERR unknown profile\n");
        assert_eq!(d.receive(b"FG2 SIGN personal abc\n", 0), "FG2 ERR bad profile or digest\n");
        assert_eq!(d.receive(format!("FG2 SIGN boss {D1}\n").as_bytes(), 0), "FG2 ERR bad profile or digest\n");
        assert_eq!(d.receive(format!("FG2 SIGN {D1}\n").as_bytes(), 0), "FG2 ERR unknown command\n");
        assert_eq!(d.receive(format!("FG2 SIGN personal {D1} x\n").as_bytes(), 0), "FG2 ERR bad path\n");
        assert_eq!(d.receive(format!("FG2 SIGN personal {D1} 2f61 x\n").as_bytes(), 0), "FG2 ERR unknown command\n");
        assert_eq!(
            d.receive(format!("FG2 SIGN personal {}zz\n", &D1[..62]).as_bytes(), 0),
            "FG2 ERR bad profile or digest\n"
        );
        assert_eq!(d.receive(&[b'F', 0xff, b'\n'], 0), "FG2 ERR not ascii\n");
        let long = vec![b'a'; 3 * MAX_LINE];
        assert_eq!(d.receive(&long, 0), "");
        assert_eq!(
            d.receive(b"\nFG2 PUBKEY personal\n", 0),
            format!("FG2 ERR line too long\nFG2 PUBKEY personal {KAT_PUBKEY}\n")
        );
        assert!(!d.is_armed());
    }
}
