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
//! host -> dongle                 dongle -> host
//! FG2 PUBKEY <profile>           FG2 PUBKEY <profile> <pubkey>
//! FG2 SIGN <profile> <digest>    FG2 ARMED <digest>
//!   ... button pressed ...       FG2 SIG <digest> <signature>
//!   ... or no press in time ...  FG2 DENY <digest> timeout
//! FG2 CANCEL                     FG2 DENY <digest> cancelled
//! anything else                  FG2 ERR <reason>
//! ```
//!
//! `<digest>` is the SHA-256 of the daemon's request (64 hex digits). The
//! signature is Ed25519 over `CONTEXT || digest`, with the key of the profile
//! that `SIGN` named; the fixed context means these keys can never sign
//! anything but a fanguard approval.
//!
//! One press signs one request. The press must start after the request
//! arrived: a button that is already down when `SIGN` comes in does not
//! count until it has been released and pressed again.

use ed25519_compact::{KeyPair, Seed};

/// Prefix of every signed message.
pub const CONTEXT: &[u8] = b"fanguard-approval-v1\0";
pub const DIGEST_LEN: usize = 32;
/// The profiles, in the order of their key seeds.
pub const PROFILES: [&str; 2] = ["personal", "work"];
/// The button must read as pressed for this long before it counts.
pub const DEBOUNCE_MS: u64 = 30;
/// A request the host never cancels is dropped after this long.
pub const ARM_TIMEOUT_MS: u64 = 120_000;
/// Longest line accepted from the host; the rest of an overlong line is discarded.
pub const MAX_LINE: usize = 128;

struct Armed {
    /// Index of the profile whose key is to sign.
    profile: usize,
    digest: [u8; DIGEST_LEN],
    deadline_ms: u64,
    /// The button has been seen up since the request arrived.
    released: bool,
    /// When the current press started, if the button is down.
    pressed_since_ms: Option<u64>,
}

pub struct Dongle {
    keys: [KeyPair; PROFILES.len()],
    line: Vec<u8>,
    /// The current line is too long; drop bytes until the next newline.
    overflow: bool,
    armed: Option<Armed>,
}

impl Dongle {
    /// `seeds`: the key seed of each profile, in the order of `PROFILES`.
    pub fn new(seeds: [[u8; 32]; PROFILES.len()]) -> Self {
        Dongle {
            keys: seeds.map(|seed| KeyPair::from_seed(Seed::new(seed))),
            line: Vec::with_capacity(MAX_LINE),
            overflow: false,
            armed: None,
        }
    }

    pub fn public_key(&self, profile: usize) -> [u8; 32] { *self.keys[profile].pk }

    /// A request is waiting for the button; call `tick` regularly.
    pub fn is_armed(&self) -> bool { self.armed.is_some() }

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
            self.armed = None;
            return out;
        }
        if !pressed {
            armed.released = true;
            armed.pressed_since_ms = None;
        } else if armed.released {
            let since = *armed.pressed_since_ms.get_or_insert(now_ms);
            if now_ms - since >= DEBOUNCE_MS {
                let mut msg = [0u8; CONTEXT.len() + DIGEST_LEN];
                msg[..CONTEXT.len()].copy_from_slice(CONTEXT);
                msg[CONTEXT.len()..].copy_from_slice(&armed.digest);
                let sig = self.keys[armed.profile].sk.sign(msg, None);
                out.push_str("FG2 SIG ");
                push_hex(&mut out, &armed.digest);
                out.push(' ');
                push_hex(&mut out, &sig[..]);
                out.push('\n');
                self.armed = None;
            }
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
        match (words.next(), words.next(), words.next(), words.next()) {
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
            (Some("SIGN"), Some(name), Some(hex), None) => {
                let (Some(p), Some(digest)) = (profile(name), parse_hex::<DIGEST_LEN>(hex)) else {
                    out.push_str("FG2 ERR bad profile or digest\n");
                    return;
                };
                match &self.armed {
                    // The host repeats SIGN until it sees ARMED; keep the state.
                    Some(a) if a.profile == p && a.digest == digest => {}
                    other => {
                        if let Some(old) = other {
                            deny(out, &old.digest, "replaced");
                        }
                        self.armed = Some(Armed {
                            profile: p,
                            digest,
                            deadline_ms: now_ms + ARM_TIMEOUT_MS,
                            released: false,
                            pressed_since_ms: None,
                        });
                    }
                }
                out.push_str("FG2 ARMED ");
                push_hex(out, &digest);
                out.push('\n');
            }
            (Some("CANCEL"), None, None, None) => match self.armed.take() {
                Some(a) => deny(out, &a.digest, "cancelled"),
                None => out.push_str("FG2 ERR nothing to cancel\n"),
            },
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

    fn armed(profile: &str, digest: &str) -> Dongle {
        let mut d = Dongle::new(SEEDS);
        let reply = d.receive(format!("FG2 SIGN {profile} {digest}\n").as_bytes(), 0);
        assert_eq!(reply, format!("FG2 ARMED {digest}\n"));
        d
    }

    /// Releases, then holds the button from `t` until the dongle answers.
    fn press(d: &mut Dongle, t: u64) -> String {
        assert_eq!(d.tick(false, t), "");
        assert_eq!(d.tick(true, t + 1), "");
        d.tick(true, t + 1 + DEBOUNCE_MS)
    }

    /// Does `reply` hold a signature for `digest` by the key of this profile?
    fn verify(d: &Dongle, profile: usize, digest: &str, reply: &str, context: &[u8]) -> bool {
        let sig_hex = reply.strip_prefix(&format!("FG2 SIG {digest} ")).unwrap().trim_end();
        let sig = Signature::from_slice(&parse_hex::<64>(sig_hex).unwrap()).unwrap();
        let mut msg = context.to_vec();
        msg.extend_from_slice(&parse_hex::<32>(digest).unwrap());
        PublicKey::new(d.public_key(profile)).verify(&msg, &sig).is_ok()
    }

    #[test]
    fn signature_verifies_over_context_and_digest() {
        let mut d = armed("personal", D1);
        let reply = press(&mut d, 10);
        assert!(verify(&d, 0, D1, &reply, CONTEXT));
        // the bare digest, without the context, must not verify
        assert!(!verify(&d, 0, D1, &reply, b""));
    }

    #[test]
    fn each_profile_signs_with_its_own_key() {
        let mut p = armed("personal", D1);
        let reply = press(&mut p, 10);
        assert!(verify(&p, 0, D1, &reply, CONTEXT));
        assert!(!verify(&p, 1, D1, &reply, CONTEXT));

        let mut w = armed("work", D1);
        let reply = press(&mut w, 10);
        assert!(verify(&w, 1, D1, &reply, CONTEXT));
        assert!(!verify(&w, 0, D1, &reply, CONTEXT));
    }

    /// The same vector is checked by the daemon's tests (src/dongle.zig), so
    /// both sides agree on the key, the context and the encoding.
    #[test]
    fn known_answer() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 PUBKEY personal\n", 0), format!("FG2 PUBKEY personal {KAT_PUBKEY}\n"));
        assert_eq!(press(&mut d, 10), format!("FG2 SIG {D1} {KAT_SIG}\n"));
    }
    const KAT_PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const KAT_SIG: &str = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8\
                           0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";

    #[test]
    fn one_press_signs_one_request() {
        let mut d = armed("personal", D1);
        assert!(press(&mut d, 10).starts_with("FG2 SIG "));
        assert!(!d.is_armed());
        // still held, and pressed again: nothing is armed, nothing is signed
        assert_eq!(d.tick(true, 100), "");
        assert_eq!(press(&mut d, 200), "");
    }

    #[test]
    fn button_held_before_the_request_does_not_count() {
        let mut d = armed("personal", D1);
        for t in 0..10 {
            assert_eq!(d.tick(true, t * 100), "");
        }
        assert!(press(&mut d, 2000).starts_with("FG2 SIG "));
    }

    #[test]
    fn bounce_shorter_than_debounce_does_not_count() {
        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, 0), "");
        assert_eq!(d.tick(true, 1), "");
        assert_eq!(d.tick(false, DEBOUNCE_MS - 1), "");
        assert_eq!(d.tick(true, DEBOUNCE_MS), "");
        assert_eq!(d.tick(true, 2 * DEBOUNCE_MS - 1), "");
        assert!(d.is_armed());
    }

    #[test]
    fn cancel_timeout_and_replace_deny() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 CANCEL\n", 5), format!("FG2 DENY {D1} cancelled\n"));
        assert_eq!(press(&mut d, 10), "");

        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, ARM_TIMEOUT_MS), format!("FG2 DENY {D1} timeout\n"));
        assert_eq!(press(&mut d, ARM_TIMEOUT_MS + 10), "");

        let mut d = armed("personal", D1);
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D2}\n"));
        assert!(press(&mut d, 10).starts_with(&format!("FG2 SIG {D2} ")));

        // the same request for another profile: that profile's key signs
        let mut d = armed("personal", D1);
        let reply = d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D1}\n"));
        let reply = press(&mut d, 10);
        assert!(verify(&d, 1, D1, &reply, CONTEXT));
    }

    #[test]
    fn repeated_sign_keeps_the_press_in_progress() {
        let mut d = armed("personal", D1);
        assert_eq!(d.tick(false, 10), "");
        assert_eq!(d.tick(true, 11), "");
        let again = d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), 20);
        assert_eq!(again, format!("FG2 ARMED {D1}\n"));
        assert!(d.tick(true, 11 + DEBOUNCE_MS).starts_with("FG2 SIG "));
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
        assert_eq!(d.receive(format!("FG2 SIGN personal {D1} x\n").as_bytes(), 0), "FG2 ERR unknown command\n");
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
