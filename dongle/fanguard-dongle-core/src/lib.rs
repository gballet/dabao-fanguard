//! The fanguard dongle without its hardware: the serial protocol, the button
//! logic and the signature. The firmware (`fanguard-dongle`) feeds it bytes
//! from USB serial and samples of the button pin; the simulator
//! (`fanguard-dongle-sim`) feeds it stdin and a file. Both run this code.
//!
//! The dongle holds one key per profile (`PROFILES`), and at most one profile
//! is active: only its key signs. No profile is active after power-up.
//! Activating one takes a long press, a different gesture from the short
//! press that approves an access, so neither can be mistaken for the other.
//!
//! Protocol: ASCII lines ending in '\n' ('\r' is ignored).
//!
//! ```text
//! host -> dongle                 dongle -> host
//! FG2 STATUS                     FG2 PROFILE <profile|none>
//! FG2 PUBKEY <profile>           FG2 PUBKEY <profile> <pubkey>
//! FG2 SWITCH <profile>           FG2 SWITCHING <profile>
//!   ... button held down ...     FG2 PROFILE <profile>
//!   ... or not in time ...       FG2 KEPT <profile|none> timeout
//! FG2 SWITCH none                FG2 PROFILE none          (no press needed)
//! FG2 SIGN <profile> <digest>    FG2 ARMED <digest>
//!   ... button pressed ...       FG2 SIG <digest> <signature>
//!   ... or not in time ...       FG2 DENY <digest> timeout
//!   <profile> is not active      FG2 DENY <digest> inactive
//! FG2 CANCEL                     FG2 DENY <digest> cancelled
//!                                FG2 KEPT <profile|none> cancelled
//! anything else                  FG2 ERR <reason>
//! ```
//!
//! `<digest>` is the SHA-256 of the daemon's request (64 hex digits). The
//! signature is Ed25519 over `CONTEXT || digest`, with the active profile's
//! key; the fixed context means these keys can never sign anything but a
//! fanguard approval.
//!
//! One press signs one request, and one thing is waited for at a time. A press
//! must start after its command arrived: a button that is already down does
//! not count until it has been released and pressed again.

use ed25519_compact::{KeyPair, Seed};

/// Prefix of every signed message.
pub const CONTEXT: &[u8] = b"fanguard-approval-v1\0";
pub const DIGEST_LEN: usize = 32;
/// The profiles, in the order of their key seeds.
pub const PROFILES: [&str; 2] = ["personal", "work"];
/// The button must read as pressed for this long to approve an access.
pub const DEBOUNCE_MS: u64 = 30;
/// The button must be held down for this long to activate a profile.
pub const LONG_PRESS_MS: u64 = 2000;
/// A command the host never cancels is dropped after this long.
pub const WAIT_TIMEOUT_MS: u64 = 120_000;
/// Longest line accepted from the host; the rest of an overlong line is discarded.
pub const MAX_LINE: usize = 128;

enum What {
    Sign([u8; DIGEST_LEN]),
    /// Activate the profile with this index.
    Switch(usize),
}

/// What the button is being waited for.
struct Waiting {
    what: What,
    deadline_ms: u64,
    /// The button has been seen up since the command arrived.
    released: bool,
    /// When the current press started, if the button is down.
    pressed_since_ms: Option<u64>,
}

impl Waiting {
    fn new(what: What, now_ms: u64) -> Self {
        Waiting { what, deadline_ms: now_ms + WAIT_TIMEOUT_MS, released: false, pressed_since_ms: None }
    }
}

pub struct Dongle {
    keys: [KeyPair; PROFILES.len()],
    active: Option<usize>,
    waiting: Option<Waiting>,
    line: Vec<u8>,
    /// The current line is too long; drop bytes until the next newline.
    overflow: bool,
}

impl Dongle {
    /// `seeds`: the key seed of each profile, in the order of `PROFILES`.
    pub fn new(seeds: [[u8; 32]; PROFILES.len()]) -> Self {
        Dongle {
            keys: seeds.map(|seed| KeyPair::from_seed(Seed::new(seed))),
            active: None,
            waiting: None,
            line: Vec::with_capacity(MAX_LINE),
            overflow: false,
        }
    }

    pub fn public_key(&self, profile: usize) -> [u8; 32] { *self.keys[profile].pk }

    /// The button is being waited for; call `tick` regularly.
    pub fn is_waiting(&self) -> bool { self.waiting.is_some() }

    fn active_name(&self) -> &'static str { self.active.map_or("none", |p| PROFILES[p]) }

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
        let Some(waiting) = self.waiting.as_mut() else { return out };
        if now_ms >= waiting.deadline_ms {
            self.give_up("timeout", &mut out);
            return out;
        }
        if !pressed {
            waiting.released = true;
            waiting.pressed_since_ms = None;
            return out;
        }
        if !waiting.released {
            return out;
        }
        let held_ms = now_ms - *waiting.pressed_since_ms.get_or_insert(now_ms);
        match waiting.what {
            What::Sign(digest) if held_ms >= DEBOUNCE_MS => {
                // SIGN is only accepted for the active profile, and
                // deactivating it gives up on the request.
                let Some(profile) = self.active else { return out };
                let mut msg = [0u8; CONTEXT.len() + DIGEST_LEN];
                msg[..CONTEXT.len()].copy_from_slice(CONTEXT);
                msg[CONTEXT.len()..].copy_from_slice(&digest);
                let sig = self.keys[profile].sk.sign(msg, None);
                out.push_str("FG2 SIG ");
                push_hex(&mut out, &digest);
                out.push(' ');
                push_hex(&mut out, &sig[..]);
                out.push('\n');
                self.waiting = None;
            }
            What::Switch(profile) if held_ms >= LONG_PRESS_MS => {
                self.active = Some(profile);
                self.waiting = None;
                self.report_profile(&mut out);
            }
            _ => {}
        }
        out
    }

    fn report_profile(&self, out: &mut String) {
        out.push_str("FG2 PROFILE ");
        out.push_str(self.active_name());
        out.push('\n');
    }

    /// Stops waiting for the button and tells the host why.
    fn give_up(&mut self, reason: &str, out: &mut String) {
        match self.waiting.take().map(|w| w.what) {
            Some(What::Sign(digest)) => deny(out, &digest, reason),
            Some(What::Switch(_)) => {
                out.push_str("FG2 KEPT ");
                out.push_str(self.active_name());
                out.push(' ');
                out.push_str(reason);
                out.push('\n');
            }
            None => {}
        }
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
        match (words.next(), words.next(), words.next(), words.next()) {
            (Some("STATUS"), None, None, None) => self.report_profile(out),
            (Some("PUBKEY"), Some(name), None, None) => match profile(name) {
                Some(p) => {
                    out.push_str("FG2 PUBKEY ");
                    out.push_str(name);
                    out.push(' ');
                    push_hex(out, &self.public_key(p));
                    out.push('\n');
                }
                None => out.push_str("FG2 ERR unknown profile\n"),
            },
            // Deactivating takes away rights, so it needs no press.
            (Some("SWITCH"), Some("none"), None, None) => {
                self.give_up("inactive", out);
                self.active = None;
                self.report_profile(out);
            }
            (Some("SWITCH"), Some(name), None, None) => {
                let Some(target) = profile(name) else {
                    out.push_str("FG2 ERR unknown profile\n");
                    return;
                };
                match self.waiting.as_ref().map(|w| &w.what) {
                    // The host repeats SWITCH until it sees SWITCHING; keep the state.
                    Some(What::Switch(t)) if *t == target => {}
                    Some(What::Sign(_)) => {
                        out.push_str("FG2 KEPT ");
                        out.push_str(self.active_name());
                        out.push_str(" busy\n");
                        return;
                    }
                    _ if self.active == Some(target) => {
                        self.give_up("replaced", out);
                        self.report_profile(out);
                        return;
                    }
                    _ => {
                        self.give_up("replaced", out);
                        self.waiting = Some(Waiting::new(What::Switch(target), now_ms));
                    }
                }
                out.push_str("FG2 SWITCHING ");
                out.push_str(name);
                out.push('\n');
            }
            (Some("SIGN"), Some(name), Some(hex), None) => {
                let (Some(p), Some(digest)) = (profile(name), parse_hex::<DIGEST_LEN>(hex)) else {
                    out.push_str("FG2 ERR bad profile or digest\n");
                    return;
                };
                if self.active != Some(p) {
                    deny(out, &digest, "inactive");
                    return;
                }
                match self.waiting.as_ref().map(|w| &w.what) {
                    // The host repeats SIGN until it sees ARMED; keep the state.
                    Some(What::Sign(d)) if *d == digest => {}
                    Some(What::Switch(_)) => {
                        deny(out, &digest, "busy");
                        return;
                    }
                    _ => {
                        self.give_up("replaced", out);
                        self.waiting = Some(Waiting::new(What::Sign(digest), now_ms));
                    }
                }
                out.push_str("FG2 ARMED ");
                push_hex(out, &digest);
                out.push('\n');
            }
            (Some("CANCEL"), None, None, None) => {
                if self.waiting.is_some() {
                    self.give_up("cancelled", out);
                } else {
                    out.push_str("FG2 ERR nothing to cancel\n");
                }
            }
            _ => out.push_str("FG2 ERR unknown command\n"),
        }
    }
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

#[cfg(test)]
mod tests {
    use ed25519_compact::{PublicKey, Signature};

    use super::*;

    const SEEDS: [[u8; 32]; 2] = [[7; 32], [8; 32]];
    const D1: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const D2: &str = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// Releases, then holds the button from `t` for `ms`; returns what the
    /// dongle said by then.
    fn hold(d: &mut Dongle, t: u64, ms: u64) -> String {
        let mut out = d.tick(false, t);
        out += &d.tick(true, t + 1);
        out + &d.tick(true, t + 1 + ms)
    }

    fn press(d: &mut Dongle, t: u64) -> String { hold(d, t, DEBOUNCE_MS) }

    /// A dongle with `profile` active; the clock is past `LONG_PRESS_MS`.
    fn active(profile: &str) -> Dongle {
        let mut d = Dongle::new(SEEDS);
        let reply = d.receive(format!("FG2 SWITCH {profile}\n").as_bytes(), 0);
        assert_eq!(reply, format!("FG2 SWITCHING {profile}\n"));
        assert_eq!(hold(&mut d, 1, LONG_PRESS_MS), format!("FG2 PROFILE {profile}\n"));
        d
    }

    const T: u64 = 10_000;

    fn armed(profile: &str, digest: &str) -> Dongle {
        let mut d = active(profile);
        let reply = d.receive(format!("FG2 SIGN {profile} {digest}\n").as_bytes(), T);
        assert_eq!(reply, format!("FG2 ARMED {digest}\n"));
        d
    }

    fn verify(d: &Dongle, profile: usize, digest: &str, reply: &str) -> bool {
        let sig_hex = reply.strip_prefix(&format!("FG2 SIG {digest} ")).unwrap().trim_end();
        let sig = Signature::from_slice(&parse_hex::<64>(sig_hex).unwrap()).unwrap();
        let mut msg = CONTEXT.to_vec();
        msg.extend_from_slice(&parse_hex::<32>(digest).unwrap());
        PublicKey::new(d.public_key(profile)).verify(&msg, &sig).is_ok()
    }

    #[test]
    fn nothing_is_active_at_first_and_nothing_can_be_signed() {
        let mut d = Dongle::new(SEEDS);
        assert_eq!(d.receive(b"FG2 STATUS\n", 0), "FG2 PROFILE none\n");
        let reply = d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), 0);
        assert_eq!(reply, format!("FG2 DENY {D1} inactive\n"));
        assert_eq!(press(&mut d, 10), "");
    }

    #[test]
    fn each_profile_signs_with_its_own_key() {
        let mut p = armed("personal", D1);
        let reply = press(&mut p, T + 10);
        assert!(verify(&p, 0, D1, &reply));
        assert!(!verify(&p, 1, D1, &reply));

        let mut w = armed("work", D1);
        let reply = press(&mut w, T + 10);
        assert!(verify(&w, 1, D1, &reply));
        assert!(!verify(&w, 0, D1, &reply));
    }

    /// The same vector is checked by the daemon's tests (src/dongle.zig), so
    /// both sides agree on the key, the context and the encoding.
    #[test]
    fn known_answer() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 PUBKEY personal\n", T), format!("FG2 PUBKEY personal {KAT_PUBKEY}\n"));
        assert_eq!(press(&mut d, T + 10), format!("FG2 SIG {D1} {KAT_SIG}\n"));
    }
    const KAT_PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const KAT_SIG: &str = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8\
                           0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";

    #[test]
    fn the_inactive_profile_cannot_sign() {
        let mut d = active("personal");
        let reply = d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), T);
        assert_eq!(reply, format!("FG2 DENY {D1} inactive\n"));
        assert_eq!(press(&mut d, T + 10), "");
        assert_eq!(d.receive(b"FG2 STATUS\n", T + 100), "FG2 PROFILE personal\n");
    }

    #[test]
    fn a_short_press_does_not_switch_profiles() {
        let mut d = active("personal");
        assert_eq!(d.receive(b"FG2 SWITCH work\n", T), "FG2 SWITCHING work\n");
        assert_eq!(hold(&mut d, T + 10, LONG_PRESS_MS - 1), "");
        // released just before the time is up: the hold starts over
        assert_eq!(hold(&mut d, T + 5000, LONG_PRESS_MS - 1), "");
        assert_eq!(d.receive(b"FG2 STATUS\n", T + 9000), "FG2 PROFILE personal\n");
        assert_eq!(hold(&mut d, T + 10_000, LONG_PRESS_MS), "FG2 PROFILE work\n");
    }

    #[test]
    fn a_long_press_does_not_sign_twice_or_switch_unasked() {
        let mut d = armed("personal", D1);
        // held far longer than a profile switch takes: one signature, no switch
        let reply = hold(&mut d, T + 10, 3 * LONG_PRESS_MS);
        assert!(verify(&d, 0, D1, &reply));
        assert_eq!(d.tick(true, T + 20_000), "");
        assert_eq!(d.receive(b"FG2 STATUS\n", T + 20_000), "FG2 PROFILE personal\n");
    }

    #[test]
    fn one_thing_is_waited_for_at_a_time() {
        // no switching while a signature is waited for
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 SWITCH work\n", T + 1), "FG2 KEPT personal busy\n");
        assert!(press(&mut d, T + 10).starts_with("FG2 SIG "));

        // no signing while a switch is waited for
        let mut d = active("personal");
        assert_eq!(d.receive(b"FG2 SWITCH work\n", T), "FG2 SWITCHING work\n");
        let reply = d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), T + 1);
        assert_eq!(reply, format!("FG2 DENY {D1} busy\n"));
        assert_eq!(press(&mut d, T + 10), "");
    }

    #[test]
    fn deactivating_needs_no_press_and_drops_what_was_waited_for() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 SWITCH none\n", T + 1), format!("FG2 DENY {D1} inactive\nFG2 PROFILE none\n"));
        assert_eq!(press(&mut d, T + 10), "");

        let mut d = active("work");
        assert_eq!(d.receive(b"FG2 SWITCH work\n", T), "FG2 PROFILE work\n");
        assert!(!d.is_waiting());
    }

    #[test]
    fn one_press_signs_one_request() {
        let mut d = armed("personal", D1);
        assert!(press(&mut d, T + 10).starts_with("FG2 SIG "));
        assert!(!d.is_waiting());
        // still held, and pressed again: nothing is waited for, nothing is signed
        assert_eq!(d.tick(true, T + 100), "");
        assert_eq!(press(&mut d, T + 200), "");
    }

    #[test]
    fn button_held_before_the_command_does_not_count() {
        let mut d = armed("personal", D1);
        for i in 0..10 {
            assert_eq!(d.tick(true, T + i * 100), "");
        }
        assert!(press(&mut d, T + 2000).starts_with("FG2 SIG "));

        // the long press that activated a profile does not sign what comes next
        let mut d = Dongle::new(SEEDS);
        d.receive(b"FG2 SWITCH work\n", 0);
        assert_eq!(d.tick(false, 1), "");
        assert_eq!(d.tick(true, 2), "");
        assert_eq!(d.tick(true, 2 + LONG_PRESS_MS), "FG2 PROFILE work\n");
        d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), 3000);
        assert_eq!(d.tick(true, 4000), "");
        assert!(d.is_waiting());
    }

    #[test]
    fn bounce_shorter_than_debounce_does_not_count() {
        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, T), "");
        assert_eq!(d.tick(true, T + 1), "");
        assert_eq!(d.tick(false, T + DEBOUNCE_MS - 1), "");
        assert_eq!(d.tick(true, T + DEBOUNCE_MS), "");
        assert_eq!(d.tick(true, T + 2 * DEBOUNCE_MS - 1), "");
        assert!(d.is_waiting());
    }

    #[test]
    fn cancel_timeout_and_replace() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 CANCEL\n", T + 5), format!("FG2 DENY {D1} cancelled\n"));
        assert_eq!(press(&mut d, T + 10), "");

        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, T + WAIT_TIMEOUT_MS), format!("FG2 DENY {D1} timeout\n"));
        assert_eq!(press(&mut d, T + WAIT_TIMEOUT_MS + 10), "");

        let mut d = armed("personal", D1);
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), T + 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D2}\n"));
        assert!(press(&mut d, T + 10).starts_with(&format!("FG2 SIG {D2} ")));

        let mut d = active("personal");
        assert_eq!(d.receive(b"FG2 SWITCH work\n", T), "FG2 SWITCHING work\n");
        assert_eq!(d.receive(b"FG2 CANCEL\n", T + 5), "FG2 KEPT personal cancelled\n");
        assert_eq!(hold(&mut d, T + 10, LONG_PRESS_MS), "");

        let mut d = Dongle::new(SEEDS);
        d.receive(b"FG2 SWITCH work\n", 0);
        assert_eq!(d.tick(false, WAIT_TIMEOUT_MS), "FG2 KEPT none timeout\n");
    }

    #[test]
    fn repeated_commands_keep_the_press_in_progress() {
        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, T + 10), "");
        assert_eq!(d.tick(true, T + 11), "");
        let again = d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), T + 20);
        assert_eq!(again, format!("FG2 ARMED {D1}\n"));
        assert!(d.tick(true, T + 11 + DEBOUNCE_MS).starts_with("FG2 SIG "));

        let mut d = Dongle::new(SEEDS);
        d.receive(b"FG2 SWITCH work\n", 0);
        assert_eq!(d.tick(false, 10), "");
        assert_eq!(d.tick(true, 11), "");
        assert_eq!(d.receive(b"FG2 SWITCH work\n", 500), "FG2 SWITCHING work\n");
        assert_eq!(d.tick(true, 11 + LONG_PRESS_MS), "FG2 PROFILE work\n");
    }

    #[test]
    fn input_arrives_in_pieces_with_cr_and_blank_lines() {
        let mut d = Dongle::new(SEEDS);
        assert_eq!(d.receive(b"\r\n\nFG2 STA", 0), "");
        assert_eq!(d.receive(b"TUS\r\nFG2 CANCEL\n", 0), "FG2 PROFILE none\nFG2 ERR nothing to cancel\n");
    }

    #[test]
    fn bad_input_is_refused() {
        let mut d = active("personal");
        assert_eq!(d.receive(b"AT+GCAP\n", T), "FG2 ERR unknown protocol\n");
        assert_eq!(d.receive(b"FG1 PUBKEY\n", T), "FG2 ERR unknown protocol\n");
        assert_eq!(d.receive(b"FG2 PUBKEY\n", T), "FG2 ERR unknown command\n");
        assert_eq!(d.receive(b"FG2 PUBKEY boss\n", T), "FG2 ERR unknown profile\n");
        assert_eq!(d.receive(b"FG2 SWITCH boss\n", T), "FG2 ERR unknown profile\n");
        assert_eq!(d.receive(b"FG2 SIGN personal abc\n", T), "FG2 ERR bad profile or digest\n");
        assert_eq!(d.receive(format!("FG2 SIGN boss {D1}\n").as_bytes(), T), "FG2 ERR bad profile or digest\n");
        assert_eq!(d.receive(format!("FG2 SIGN {D1}\n").as_bytes(), T), "FG2 ERR unknown command\n");
        assert_eq!(d.receive(format!("FG2 SIGN personal {D1} x\n").as_bytes(), T), "FG2 ERR unknown command\n");
        assert_eq!(d.receive(&[b'F', 0xff, b'\n'], T), "FG2 ERR not ascii\n");
        let long = vec![b'a'; 3 * MAX_LINE];
        assert_eq!(d.receive(&long, T), "");
        assert_eq!(d.receive(b"\nFG2 STATUS\n", T), "FG2 ERR line too long\nFG2 PROFILE personal\n");
        assert!(!d.is_waiting());
    }
}
