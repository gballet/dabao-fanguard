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
//!   ... button held down ...            FG2 PQSIG <digest> <offset> <part>
//!                                         ... (PQ_SIG_LEN / PQ_CHUNK lines)
//!                                       FG2 SIG <digest> <signature>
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
//! Every approval is signed twice, over the same message: with Ed25519, and
//! with SLH-DSA-SHA2-128f (FIPS 205, pure, empty context, deterministic), a
//! hash-based scheme that a quantum computer does not break. The daemon
//! requires both. `<pubkey>` is the Ed25519 key followed by the SLH-DSA key,
//! 32 bytes each. The SLH-DSA signature, `PQ_SIG_LEN` bytes, comes first, in
//! `PQSIG` lines of `PQ_CHUNK` bytes each: `<offset>` is the decimal offset
//! of `<part>` in it. `SIG`, with the Ed25519 signature, comes last and ends
//! the answer.
//!
//! SLH-DSA signing takes long on the board, so it starts as soon as a
//! request is armed, on a thread of its own (`Signer`): the loop that
//! samples the button and listens to the host goes on meanwhile. The
//! signature stays on the dongle until the button approves; a denial drops
//! it. A press that has lasted long enough before the signature is made
//! approves all the same: the answer follows when it is.
//!
//! The button answers one request per press. Holding it down for
//! `APPROVE_PRESS_MS` approves: the dongle signs. Letting go sooner denies.
//! A request that the dongle warns of (see `risk`) takes `WARNED_PRESS_MS`.
//! The press must start after the request arrived: a button that is already
//! down when `SIGN` comes in means nothing, neither while it stays down nor
//! when it comes up; it counts once it has been released and pressed again.

use std::sync::{mpsc, Arc};
use std::time::Duration;

use ed25519_compact::{KeyPair, Seed};
use sha2::{Digest, Sha512};
use slh_dsa::{Sha2_128f, SigningKey};

use crate::risk::{History, Warning};

/// Prefix of every signed message.
pub const CONTEXT: &[u8] = b"fanguard-approval-v1\0";
pub const DIGEST_LEN: usize = 32;
/// Length of a public key as `PUBKEY` reports it: Ed25519, then SLH-DSA.
pub const PUBKEY_LEN: usize = 64;
/// Length of an SLH-DSA-SHA2-128f signature.
pub const PQ_SIG_LEN: usize = 17_088;
/// Bytes of the SLH-DSA signature per `PQSIG` line.
pub const PQ_CHUNK: usize = 64;
/// Prefix of the hash that derives a profile's SLH-DSA key from its seed.
const PQ_SEED_CONTEXT: &[u8] = b"fanguard-slh-dsa-seed-v1\0";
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
    /// The SLH-DSA signature of the request, or how far it is.
    pq: Pq,
    /// The button has been held down for long enough. The answer is the two
    /// signatures, as soon as the SLH-DSA one is made; letting go no longer
    /// changes it.
    approved: bool,
}

/// The SLH-DSA signature of a request.
enum Pq {
    /// Nobody was asked to make it: `tick` makes it when the button
    /// approves, however long that takes.
    Unasked,
    /// `pq_job` handed it out, and `pq_done` has not brought it back.
    Asked,
    Made(Vec<u8>),
}

/// The SLH-DSA signature that a request needs, to be made away from the loop
/// that samples the button: on the board, `run` takes long.
pub struct PqJob {
    request: u32,
    key: Arc<SigningKey<Sha2_128f>>,
    msg: Vec<u8>,
}

impl PqJob {
    pub fn run(self) -> PqSig { PqSig { request: self.request, bytes: pq_sign(&self.key, &self.msg) } }
}

/// What a `PqJob` made, for `Dongle::pq_done`.
pub struct PqSig {
    request: u32,
    bytes: Vec<u8>,
}

impl Armed {
    /// What both signatures cover.
    fn message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(CONTEXT.len() + DIGEST_LEN + self.path.len());
        msg.extend_from_slice(CONTEXT);
        msg.extend_from_slice(&self.digest);
        msg.extend_from_slice(&self.path);
        msg
    }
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
        /// under way; `approve_ms` once one has approved it, while
        /// its signature is still being made.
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
    pq_keys: [Arc<SigningKey<Sha2_128f>>; PROFILES.len()],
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
            pq_keys: seeds.map(|seed| {
                let mut h = Sha512::new();
                h.update(PQ_SEED_CONTEXT);
                h.update(seed);
                let h = h.finalize();
                Arc::new(SigningKey::slh_keygen_internal(&h[..16], &h[16..32], &h[32..48]))
            }),
            line: Vec::with_capacity(MAX_LINE),
            overflow: false,
            armed: None,
            history: History::default(),
            requests: 0,
            outcome: None,
        }
    }

    /// The Ed25519 key of the profile, then its SLH-DSA key.
    pub fn public_key(&self, profile: usize) -> [u8; PUBKEY_LEN] {
        let mut key = [0u8; PUBKEY_LEN];
        key[..32].copy_from_slice(&self.keys[profile].pk[..]);
        // Of the Arc, `as_ref` would be the signing key itself.
        let pq_key: &slh_dsa::VerifyingKey<Sha2_128f> = (*self.pq_keys[profile]).as_ref();
        key[32..].copy_from_slice(&pq_key.to_bytes());
        key
    }

    /// The SLH-DSA signature to make for the waiting request, if it has not
    /// been handed out already: to be run on another thread, and its result
    /// brought back with `pq_done`. See `Signer`. Until then the request is
    /// not answered, even if the button approves it meanwhile; no press is
    /// lost for that.
    pub fn pq_job(&mut self) -> Option<PqJob> {
        let armed = self.armed.as_mut().filter(|a| matches!(a.pq, Pq::Unasked))?;
        armed.pq = Pq::Asked;
        Some(PqJob { request: armed.request, key: self.pq_keys[armed.profile].clone(), msg: armed.message() })
    }

    /// Takes the signature that a job made. It is sent only if the button
    /// approves; one for a request that is gone is dropped.
    pub fn pq_done(&mut self, sig: PqSig) {
        if let Some(armed) = self.armed.as_mut().filter(|a| a.request == sig.request && matches!(a.pq, Pq::Asked)) {
            armed.pq = Pq::Made(sig.bytes);
        }
    }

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
                held_ms: if a.approved {
                    Some(approve_ms(a.warning))
                } else {
                    a.pressed_ms.map(|since| now_ms.saturating_sub(since))
                },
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
        if !armed.approved {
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
            // `pressed`, too: time during which the button may already be
            // coming up does not count towards an approval.
            armed.approved = pressed && armed.pressed_ms.is_some_and(|since| now_ms - since >= approve_ms(armed.warning));
        }
        if armed.approved {
            let msg = armed.message();
            let pq_sig = match std::mem::replace(&mut armed.pq, Pq::Asked) {
                Pq::Made(sig) => sig,
                Pq::Unasked => pq_sign(&self.pq_keys[armed.profile], &msg),
                // Still being made: the answer waits for it.
                Pq::Asked => return out,
            };
            for (i, part) in pq_sig.chunks(PQ_CHUNK).enumerate() {
                out.push_str("FG2 PQSIG ");
                push_hex(&mut out, &armed.digest);
                out.push_str(&format!(" {} ", i * PQ_CHUNK));
                push_hex(&mut out, part);
                out.push('\n');
            }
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
                            pq: Pq::Unasked,
                            approved: false,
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

/// The SLH-DSA signature of `msg`: pure FIPS 205, with an empty context and
/// no randomness, so the same request always gets the same signature.
fn pq_sign(key: &SigningKey<Sha2_128f>, msg: &[u8]) -> Vec<u8> {
    let sig = key.try_sign_with_context(msg, &[], None).expect("an empty context is never too long");
    sig.to_bytes().to_vec()
}

/// The stack of the thread that makes SLH-DSA signatures (`Signer`), for
/// the firmware and for the simulator alike. Built for x86-64, making one
/// overflows a stack of 64 KiB and fits in one of 96 KiB; on the board it
/// takes 73,204 bytes (measured by the firmware's `bench` feature).
pub const SIGNER_STACK: usize = 256 * 1024;

/// A thread that makes the SLH-DSA signatures, so that the loop which
/// samples the button and listens to the host never waits for one.
pub struct Signer {
    jobs: mpsc::Sender<PqJob>,
    made: mpsc::Receiver<PqSig>,
}

impl Signer {
    /// Starts the thread, with a stack of `stack` bytes.
    pub fn start(stack: usize) -> std::io::Result<Self> {
        let (jobs, todo) = mpsc::channel::<PqJob>();
        let (done, made) = mpsc::channel();
        std::thread::Builder::new().name("slh-dsa".into()).stack_size(stack).spawn(move || {
            while let Ok(mut job) = todo.recv() {
                // Requests that others have replaced since need no signature.
                while let Ok(newer) = todo.try_recv() {
                    job = newer;
                }
                if done.send(job.run()).is_err() {
                    return;
                }
            }
        })?;
        Ok(Signer { jobs, made })
    }

    /// Gives the dongle the signatures that the thread has made, and the
    /// thread the dongle's new request, if there is one. To be called on
    /// every turn of the loop, before `tick`.
    ///
    /// Panics if the thread is gone: nothing could be approved any more.
    pub fn turn(&self, dongle: &mut Dongle) {
        loop {
            match self.made.try_recv() {
                Ok(sig) => dongle.pq_done(sig),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => panic!("the signing thread died"),
            }
        }
        if let Some(job) = dongle.pq_job() {
            self.jobs.send(job).expect("the signing thread died");
        }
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
    use slh_dsa::VerifyingKey;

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
        let (pq_sig, sig) = split_reply(digest, reply);
        let mut msg = context.to_vec();
        msg.extend_from_slice(&parse_hex::<32>(digest).unwrap());
        msg.extend_from_slice(path);
        let key = d.public_key(profile);
        let ed_ok = PublicKey::new(key[..32].try_into().unwrap())
            .verify(&msg, &Signature::from_slice(&sig).unwrap())
            .is_ok();
        let pq_key = VerifyingKey::<Sha2_128f>::try_from(&key[32..]).unwrap();
        let pq_sig = slh_dsa::Signature::<Sha2_128f>::try_from(&pq_sig[..]).unwrap();
        let pq_ok = pq_key.try_verify_with_context(&msg, &[], &pq_sig).is_ok();
        // the two halves agree: both verify, or neither
        assert_eq!(ed_ok, pq_ok, "Ed25519 and SLH-DSA disagree");
        ed_ok
    }

    /// The SLH-DSA signature put together from the `PQSIG` lines of an
    /// approval, in order and without gaps, and the Ed25519 signature of the
    /// `SIG` line that ends it.
    fn split_reply(digest: &str, reply: &str) -> (Vec<u8>, [u8; 64]) {
        let mut lines: Vec<&str> = reply.lines().collect();
        let last = lines.pop().unwrap();
        let sig = parse_hex::<64>(last.strip_prefix(&format!("FG2 SIG {digest} ")).unwrap()).unwrap();
        let mut pq = Vec::new();
        for line in lines {
            let rest = line.strip_prefix(&format!("FG2 PQSIG {digest} ")).unwrap();
            let (offset, part) = rest.split_once(' ').unwrap();
            assert_eq!(offset.parse::<usize>().unwrap(), pq.len());
            assert!(part.len() <= 2 * PQ_CHUNK && part.len() % 2 == 0);
            pq.extend(part.as_bytes().chunks(2).map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap()));
        }
        assert_eq!(pq.len(), PQ_SIG_LEN);
        (pq, sig)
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
    /// both sides agree on the keys, the context and the encoding. The
    /// daemon's tests hold the whole SLH-DSA signature
    /// (src/testdata/kat-nopath.slhsig); here, its SHA-256.
    #[test]
    fn known_answer() {
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(b"FG2 PUBKEY personal\n", 0), format!("FG2 PUBKEY personal {KAT_PUBKEY}\n"));
        let reply = hold(&mut d, 10);
        assert!(reply.ends_with(&format!("\nFG2 SIG {D1} {KAT_SIG}\n")));
        let (pq_sig, _) = split_reply(D1, &reply);
        let mut hash = String::new();
        push_hex(&mut hash, &sha2::Sha256::digest(&pq_sig));
        assert_eq!(hash, KAT_PQ_SIG_SHA256);

        // with the path /home/me/.ssh/id_ed25519
        let mut d = Dongle::new(SEEDS);
        d.receive(format!("FG2 SIGN personal {D1} {KAT_PATH}\n").as_bytes(), 0);
        assert!(hold(&mut d, 10).ends_with(&format!("\nFG2 SIG {D1} {KAT_PATH_SIG}\n")));
    }

    /// SLH-DSA signing is deterministic, so a signature made ahead of the
    /// press, by a job, is the one that `tick` makes at the press when
    /// nobody was asked for one.
    #[test]
    fn a_signature_made_ahead_is_the_one_made_at_the_press() {
        let mut d = armed("personal", D1);
        let job = d.pq_job().unwrap();
        d.pq_done(job.run());
        assert_eq!(hold(&mut d, 10), hold(&mut armed("personal", D1), 10));

        // a request's job is handed out once, also when the host repeats
        // the request, and there is none without a request
        let mut d = armed("personal", D1);
        assert!(d.pq_job().is_some());
        d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), 5);
        assert!(d.pq_job().is_none());
        assert!(Dongle::new(SEEDS).pq_job().is_none());
    }

    /// While the signature is being made, for as long as that takes on the
    /// board, the button is read as ever.
    #[test]
    fn a_press_while_the_signature_is_being_made_counts() {
        let mut d = armed("personal", D1);
        let job = d.pq_job().unwrap();
        let mut t = 10;
        assert_eq!(sample(&mut d, &mut t, false, 50), "");
        // held down for long enough: approved, with nothing to send yet
        assert_eq!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS + 100), "");
        assert!(matches!(d.status(t), Status::Waiting { held_ms: Some(APPROVE_PRESS_MS), .. }));
        // letting go takes nothing back, nor does another press
        assert_eq!(sample(&mut d, &mut t, false, 500), "");
        assert_eq!(sample(&mut d, &mut t, true, 100), "");
        assert_eq!(sample(&mut d, &mut t, false, 500), "");
        assert!(matches!(d.status(t), Status::Waiting { held_ms: Some(APPROVE_PRESS_MS), .. }));
        // the signature is made: the answer goes out with the next sample
        d.pq_done(job.run());
        let reply = sample(&mut d, &mut t, false, 10);
        assert!(verify(&d, 0, D1, &reply, CONTEXT));
        assert!(!d.is_armed());
        assert_eq!(d.take_outcome(), Some(Outcome::Signed(0)));
    }

    #[test]
    fn a_denial_does_not_wait_for_the_signature() {
        let mut d = armed("personal", D1);
        let job = d.pq_job().unwrap();
        assert_eq!(tap(&mut d, 10), format!("FG2 DENY {D1} button\n"));

        // That signature comes when another request waits, for the same
        // digest and another path: it is not taken for this one's.
        d.receive(format!("FG2 SIGN personal {D1} 2f61\n").as_bytes(), 1000);
        let next = d.pq_job().unwrap();
        d.pq_done(job.run());
        assert_eq!(hold(&mut d, 1010), "");
        d.pq_done(next.run());
        let reply = d.tick(false, 4000);
        assert!(verify_path(&d, 0, D1, b"/a", &reply, CONTEXT));

        // the host is heard, too
        let mut d = armed("personal", D1);
        let job = d.pq_job().unwrap();
        assert_eq!(d.receive(b"FG2 CANCEL\n", 100), format!("FG2 DENY {D1} cancelled\n"));
        d.pq_done(job.run());
        assert!(!d.is_armed());

        // also once the button has approved
        let mut d = armed("personal", D1);
        let _job = d.pq_job().unwrap();
        assert_eq!(hold(&mut d, 10), "");
        assert_eq!(d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 4000), format!("FG2 DENY {D1} replaced\nFG2 ARMED {D2}\n"));
        // the approval was the old request's: this one waits for the button
        assert!(matches!(d.status(4000), Status::Waiting { held_ms: None, .. }));

        // A signature that never comes leaves an approved request to its
        // timeout.
        let mut d = armed("personal", D1);
        let _job = d.pq_job().unwrap();
        assert_eq!(hold(&mut d, 10), "");
        assert_eq!(d.tick(false, ARM_TIMEOUT_MS), format!("FG2 DENY {D1} timeout\n"));
    }

    /// The thread as the firmware and the simulator run it, with the stack
    /// they give it.
    #[test]
    fn the_signing_thread_signs_for_the_request_that_waits() {
        let signer = Signer::start(SIGNER_STACK).unwrap();
        let mut d = armed("personal", D1);
        signer.turn(&mut d);
        // replaced while the thread is at work on it
        d.receive(format!("FG2 SIGN work {D2} 2f61\n").as_bytes(), 5);

        // The button goes down at 60 ms and stays down; 10 ms on the
        // dongle's clock pass with each turn, however long the thread takes.
        let mut reply = String::new();
        let mut t = 10;
        while d.is_armed() && t < ARM_TIMEOUT_MS {
            signer.turn(&mut d);
            reply += &d.tick(t >= 60, t);
            t += 10;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(t > 60 + APPROVE_PRESS_MS, "answered at {t} ms: {reply}");
        assert!(verify_path(&d, 1, D2, b"/a", &reply, CONTEXT));
    }
    const KAT_PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c\
                              aa794adce89e3f62c46de016f3869f0aa7c35dda51ff6d47c960b81cd4ddf687";
    const KAT_SIG: &str = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8\
                           0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
    const KAT_PQ_SIG_SHA256: &str = "f56f859f914b52b00e9a18cfc52571fde9cb776bd340524f18de63333fa6b216";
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
            assert!(hold(&mut d, t).contains("\nFG2 SIG "));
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
        assert!(press(&mut d, 10, APPROVE_PRESS_MS + 10).contains("\nFG2 SIG "));
    }

    #[test]
    fn the_signature_comes_while_the_button_is_still_down() {
        let mut d = armed("personal", D1);
        let mut t = 10;
        assert_eq!(sample(&mut d, &mut t, false, 50), "");
        assert_eq!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS), "");
        assert!(sample(&mut d, &mut t, true, 20).contains("\nFG2 SIG "));
    }

    #[test]
    fn one_press_answers_one_request() {
        let mut d = armed("personal", D1);
        let mut t = 10;
        sample(&mut d, &mut t, false, 50);
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS + 100).contains("\nFG2 SIG "));
        assert!(!d.is_armed());

        // The next request arrives while the button is still down from that
        // press: neither holding on nor letting go answers it.
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), t);
        assert_eq!(reply, format!("FG2 ARMED {D2}\n"));
        assert_eq!(sample(&mut d, &mut t, true, 2 * APPROVE_PRESS_MS), "");
        assert_eq!(sample(&mut d, &mut t, false, 100), "");
        assert!(d.is_armed());
        assert!(hold(&mut d, t).contains(&format!("\nFG2 SIG {D2} ")));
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
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2).contains("\nFG2 SIG "));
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
        assert!(hold(&mut d, 10).contains(&format!("\nFG2 SIG {D2} ")));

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
        assert!(sample(&mut d, &mut t, true, APPROVE_PRESS_MS / 2 + 20).contains("\nFG2 SIG "));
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
