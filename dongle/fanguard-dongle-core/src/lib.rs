//! The fanguard dongle without its hardware: the serial protocol, the button
//! logic, the signature and the face check. The firmware (`fanguard-dongle`)
//! feeds it bytes from USB serial and samples of the button pin; the
//! simulator (`fanguard-dongle-sim`) feeds it stdin and a file. Both run this
//! code.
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
//! FG2 SIGN <profile> <digest> [<path>]  FG2 ARMED <digest> [face]
//!   ... button held down ...            FG2 SIG <digest> <signature>
//!   ... or pressed briefly ...          FG2 DENY <digest> button
//!   ... or not touched in time          FG2 DENY <digest> timeout
//!   ... or held down, but the face
//!       enrolled is not seen            FG2 DENY <digest> face
//! FG2 FACE <offset> <picture>           FG2 FACE more <offset>
//!   ... the last piece of a picture     FG2 FACE match
//!                                       FG2 FACE nomatch
//!                                       FG2 FACE taken <count>
//! FG2 FACE-ENROLL <digest>              FG2 ARMED <digest> face
//!   ... pictures, button held down      FG2 FACE-ENROLLED <digest>
//! FG2 FACE-FORGET <digest>              FG2 ARMED <digest>
//!   ... button held down ...            FG2 FACE-FORGOTTEN <digest>
//!   ... or not: as for SIGN             FG2 DENY <digest> ...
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
//! The press must start after the request arrived: a button that is already
//! down when `SIGN` comes in means nothing, neither while it stays down nor
//! when it comes up; it counts once it has been released and pressed again.
//!
//! The face check (see [`face`]). A dongle on which a face is enrolled signs
//! only if, besides the button, a picture shows that face: it says so with
//! `face` after `ARMED`, and the host then sends pictures from its camera
//! for as long as the request waits. A picture is `face::PICTURE_LEN` bytes
//! of grey, sent as hex in pieces of at most `FACE_CHUNK` bytes: `<offset>`
//! says where in the picture a piece goes, in decimal; a piece at 0 starts a
//! picture over. The dongle answers each piece but the last with the offset
//! it wants next, and the last, once it has looked at the picture, with what
//! it saw; the host sends nothing more of pictures before that answer. The
//! dongle signs once the button has been held down and a picture has shown
//! the face, in either order: a picture counts for `FACE_FRESH_MS`, and a
//! press waits `FACE_WAIT_MS` for one. Whether a picture matched is all the
//! host learns: not how nearly.
//!
//! What the dongle cannot tell is where a picture comes from: the camera is
//! the host's. The check says who is at the desk as far as the host can be
//! believed, and no further.
//!
//! `FACE-ENROLL` makes the face in the pictures that follow the enrolled
//! one, in place of any other, once `ENROL_PICTURES` of them are taken and
//! the button has been held down. `FACE-FORGET` removes the enrolled face,
//! with the button held down, and the dongle signs with the button alone
//! again; without a face enrolled, it changes nothing. Neither asks for the
//! face that is enrolled: it is the button that guards them, as it guards
//! the enrolment of the keys.

use std::fmt::Write;
use std::time::Duration;

use ed25519_compact::{KeyPair, Seed};
use face::{Embedding, Enrolment, Picture, PICTURE_LEN};

/// Prefix of every signed message.
pub const CONTEXT: &[u8] = b"fanguard-approval-v1\0";
pub const DIGEST_LEN: usize = 32;
/// The profiles, in the order of their key seeds.
pub const PROFILES: [&str; 2] = ["personal", "work"];
/// The button must be held down for this long to approve.
pub const APPROVE_PRESS_MS: u64 = 2000;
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
/// The most of a picture that one `FACE` line may carry; the daemon sends
/// this much (`FG_DONGLE_FACE_CHUNK`).
pub const FACE_CHUNK: usize = 240;
// "FG2 FACE <offset> <picture>\n"
const _: () = assert!(MAX_LINE >= "FG2 FACE ".len() + 4 + 1 + 2 * FACE_CHUNK + 1);
/// A picture that showed the enrolled face counts for this long: the button
/// must have been held down by then.
pub const FACE_FRESH_MS: u64 = 5_000;
/// Once the button has been held down, the dongle waits this long for a
/// picture that it still needs, then denies.
pub const FACE_WAIT_MS: u64 = 5_000;
/// A face is enrolled from this many pictures.
pub const ENROL_PICTURES: u32 = 5;

/// What the button is asked to allow.
enum Ask {
    /// A signature by the key of the profile with this index, over this
    /// path: what `SIGN` gave, empty if it gave none.
    Sign { profile: usize, path: Vec<u8> },
    /// The face in the pictures taken so far becomes the enrolled one.
    EnrolFace(Enrolment),
    ForgetFace,
}

impl Ask {
    /// Is `other` this request again, as the host repeats it until it sees
    /// `ARMED`?
    fn same(&self, other: &Ask) -> bool {
        match (self, other) {
            (Ask::Sign { profile: p, path: a }, Ask::Sign { profile: q, path: b }) => p == q && a == b,
            (Ask::EnrolFace(_), Ask::EnrolFace(_)) | (Ask::ForgetFace, Ask::ForgetFace) => true,
            _ => false,
        }
    }
}

struct Armed {
    /// Which request this is, of those the dongle has had: see `Status`.
    request: u32,
    ask: Ask,
    digest: [u8; DIGEST_LEN],
    /// The path as the screen shows it, in printable ASCII.
    shown: String,
    since_ms: u64,
    deadline_ms: u64,
    /// The button is down, bounce filtered out. Taken to be down when the
    /// request arrives, so that it has to be seen up before a press counts.
    down: bool,
    /// Since when the pin has read the opposite of `down`, if it does now.
    changed_ms: Option<u64>,
    /// When the press that will answer the request started.
    pressed_ms: Option<u64>,
    /// When that press had lasted long enough to approve, if it has. From
    /// then on the button has said its part, and what is missing is a face.
    held_ms: Option<u64>,
    /// When a picture last showed the enrolled face.
    seen_ms: Option<u64>,
}

impl Armed {
    fn what(&self) -> What {
        match &self.ask {
            Ask::Sign { profile, .. } => What::Sign(*profile),
            Ask::EnrolFace(_) => What::EnrolFace,
            Ask::ForgetFace => What::ForgetFace,
        }
    }

    /// Where the request stands with the camera, on a dongle that has a
    /// face enrolled or not.
    fn face(&self, enrolled: bool, now_ms: u64) -> Face {
        match &self.ask {
            Ask::Sign { .. } if !enrolled => Face::NotAsked,
            Ask::Sign { .. } => match self.seen_ms {
                Some(at) if now_ms.saturating_sub(at) <= FACE_FRESH_MS => Face::Seen,
                _ => Face::Wanted,
            },
            Ask::EnrolFace(enrolment) => Face::Taken(enrolment.pictures()),
            Ask::ForgetFace => Face::NotAsked,
        }
    }

    fn takes_pictures(&self, enrolled: bool) -> bool { self.face(enrolled, 0) != Face::NotAsked }
}

/// What a request asks for, for the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// A signature by the key of the profile with this index.
    Sign(usize),
    EnrolFace,
    ForgetFace,
}

/// Where a request stands with the camera, for the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Face {
    /// The request needs no picture.
    NotAsked,
    /// No picture has shown the enrolled face of late.
    Wanted,
    /// One has.
    Seen,
    /// A face is being enrolled: this many pictures of it are taken, of
    /// `ENROL_PICTURES`.
    Taken(u32),
}

impl Face {
    /// Has the camera done its part?
    pub fn ready(self) -> bool {
        match self {
            Face::NotAsked | Face::Seen => true,
            Face::Wanted => false,
            Face::Taken(pictures) => pictures >= ENROL_PICTURES,
        }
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
        what: What,
        face: Face,
        /// The path of the file, in printable ASCII; empty if not known.
        path: &'a str,
        /// How long the request has been waiting.
        waited_ms: u64,
        /// How long the press that will answer it has lasted, if one is
        /// under way: `APPROVE_PRESS_MS` once it has lasted long enough.
        held_ms: Option<u64>,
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
    /// The button was held down, but no picture showed the enrolled face.
    NoFace,
    FaceEnrolled,
    FaceForgotten,
}

/// A picture that the dongle wants looked at: see [`Dongle::take_face_job`].
pub struct FaceJob {
    /// The request that the picture was sent for.
    pub request: u32,
    pub picture: Box<Picture>,
}

pub struct Dongle {
    keys: [KeyPair; PROFILES.len()],
    line: Vec<u8>,
    /// The current line is too long; drop bytes until the next newline.
    overflow: bool,
    armed: Option<Armed>,
    /// How many requests have been armed.
    requests: u32,
    /// How the last request ended, until `take_outcome` fetches it.
    outcome: Option<Outcome>,
    /// The enrolled face, if there is one.
    template: Option<Embedding>,
    /// `template` is not what it was when `take_new_template` last looked.
    template_changed: bool,
    /// The pieces received of the picture on its way.
    picture: Vec<u8>,
    /// A whole picture, until `take_face_job` fetches it.
    job: Option<FaceJob>,
    /// A picture was handed out and `face_done` has not been called for it.
    looking: bool,
}

impl Dongle {
    /// `seeds`: the key seed of each profile, in the order of `PROFILES`.
    /// `template`: the enrolled face, as `take_new_template` last gave it.
    pub fn new(seeds: [[u8; 32]; PROFILES.len()], template: Option<Embedding>) -> Self {
        Dongle {
            keys: seeds.map(|seed| KeyPair::from_seed(Seed::new(seed))),
            line: Vec::with_capacity(MAX_LINE),
            overflow: false,
            armed: None,
            requests: 0,
            outcome: None,
            template,
            template_changed: false,
            picture: Vec::new(),
            job: None,
            looking: false,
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
                what: a.what(),
                face: a.face(self.template.is_some(), now_ms),
                path: &a.shown,
                waited_ms: now_ms.saturating_sub(a.since_ms),
                held_ms: match a.held_ms {
                    Some(_) => Some(APPROVE_PRESS_MS),
                    None => a.pressed_ms.map(|since| now_ms.saturating_sub(since)),
                },
            },
        }
    }

    /// How the last request ended, once: `None` if that was fetched already
    /// or another request has replaced it.
    pub fn take_outcome(&mut self) -> Option<Outcome> { self.outcome.take() }

    /// The enrolled face, once after it has changed: `Some(None)` if it was
    /// forgotten. For the caller to keep, and give to `new` at the next start.
    pub fn take_new_template(&mut self) -> Option<Option<Embedding>> {
        core::mem::take(&mut self.template_changed).then_some(self.template)
    }

    /// A picture that has arrived whole, once. The caller computes
    /// `face::embed` of it, which takes long (so the firmware does it on
    /// another thread, and goes on sampling the button), and gives the
    /// result to `face_done`.
    pub fn take_face_job(&mut self) -> Option<FaceJob> { self.job.take() }

    /// How near `seen` is to the enrolled face (see `face::similarity`), for
    /// the dongle's own log: the host is not told.
    pub fn similarity_to_enrolled(&self, seen: &Embedding) -> Option<i32> {
        self.template.as_ref().map(|template| face::similarity(seen, template))
    }

    /// Takes the embedding of the picture that `take_face_job` gave out for
    /// `request`, and returns the bytes to send.
    pub fn face_done(&mut self, request: u32, seen: &Embedding, now_ms: u64) -> String {
        let mut out = String::new();
        self.looking = false;
        let template = self.template;
        // A request that has ended meanwhile has been answered already.
        let Some(armed) = self.armed.as_mut().filter(|a| a.request == request) else { return out };
        match (&mut armed.ask, template) {
            (Ask::Sign { .. }, Some(template)) => {
                if face::matches(seen, &template) {
                    armed.seen_ms = Some(now_ms);
                    out.push_str("FG2 FACE match\n");
                } else {
                    out.push_str("FG2 FACE nomatch\n");
                }
            }
            (Ask::EnrolFace(enrolment), _) => {
                if enrolment.pictures() < ENROL_PICTURES {
                    enrolment.add(seen);
                }
                let _ = writeln!(out, "FG2 FACE taken {}", enrolment.pictures());
            }
            // No picture is taken for any other request.
            _ => return out,
        }
        self.settle(now_ms, &mut out);
        out
    }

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
            self.end(&mut out, "timeout", Outcome::TimedOut);
            return out;
        }
        if pressed == armed.down {
            armed.changed_ms = None;
        } else {
            let since = *armed.changed_ms.get_or_insert(now_ms);
            if now_ms - since >= DEBOUNCE_MS {
                armed.down = pressed;
                armed.changed_ms = None;
                if armed.held_ms.is_some() {
                    // The press has said its part: letting go takes nothing back.
                } else if pressed {
                    armed.pressed_ms = Some(since);
                } else if armed.pressed_ms.is_some() {
                    // let go before the time to approve was up
                    self.end(&mut out, "button", Outcome::Refused);
                    return out;
                }
            }
        }
        // `pressed`, too: time during which the button may already be coming
        // up does not count towards an approval.
        if armed.held_ms.is_none() && pressed && armed.pressed_ms.is_some_and(|since| now_ms - since >= APPROVE_PRESS_MS) {
            armed.held_ms = Some(now_ms);
        }
        self.settle(now_ms, &mut out);
        out
    }

    /// Ends the request if the button has been held down for long enough:
    /// with what it asks for, if the camera has done its part too, or with a
    /// denial once that has been missing for too long.
    fn settle(&mut self, now_ms: u64, out: &mut String) {
        let Some(armed) = &self.armed else { return };
        let Some(held_ms) = armed.held_ms else { return };
        if armed.face(self.template.is_some(), now_ms).ready() {
            self.grant(out);
        } else if now_ms.saturating_sub(held_ms) >= FACE_WAIT_MS {
            self.end(out, "face", Outcome::NoFace);
        }
    }

    /// Does what the request asks for, and ends it.
    fn grant(&mut self, out: &mut String) {
        let Some(armed) = self.armed.take() else { return };
        self.outcome = Some(match armed.ask {
            Ask::Sign { profile, path } => {
                let mut msg = Vec::with_capacity(CONTEXT.len() + DIGEST_LEN + path.len());
                msg.extend_from_slice(CONTEXT);
                msg.extend_from_slice(&armed.digest);
                msg.extend_from_slice(&path);
                let sig = self.keys[profile].sk.sign(msg, None);
                out.push_str("FG2 SIG ");
                push_hex(out, &armed.digest);
                out.push(' ');
                push_hex(out, &sig[..]);
                out.push('\n');
                Outcome::Signed(profile)
            }
            Ask::EnrolFace(enrolment) => {
                self.template = Some(enrolment.template());
                self.template_changed = true;
                out.push_str("FG2 FACE-ENROLLED ");
                push_hex(out, &armed.digest);
                out.push('\n');
                Outcome::FaceEnrolled
            }
            Ask::ForgetFace => {
                self.template = None;
                self.template_changed = true;
                out.push_str("FG2 FACE-FORGOTTEN ");
                push_hex(out, &armed.digest);
                out.push('\n');
                Outcome::FaceForgotten
            }
        });
    }

    /// Ends the request with a denial.
    fn end(&mut self, out: &mut String, reason: &str, outcome: Outcome) {
        if let Some(armed) = self.armed.take() {
            deny(out, &armed.digest, reason);
            self.outcome = Some(outcome);
        }
    }

    /// Makes `ask` the request that waits for the button, unless it does
    /// already, and says so.
    fn arm(&mut self, ask: Ask, digest: [u8; DIGEST_LEN], shown: String, now_ms: u64, out: &mut String) {
        match &self.armed {
            // The host repeats a command until it sees ARMED; keep the state.
            // With another path it is another request: that path is what
            // would be shown and signed.
            Some(a) if a.digest == digest && a.ask.same(&ask) => {}
            other => {
                if let Some(old) = other {
                    deny(out, &old.digest, "replaced");
                }
                self.outcome = None;
                self.requests = self.requests.wrapping_add(1);
                // A picture that was on its way was for the request before.
                self.picture.clear();
                self.armed = Some(Armed {
                    request: self.requests,
                    ask,
                    digest,
                    shown,
                    since_ms: now_ms,
                    deadline_ms: now_ms + ARM_TIMEOUT_MS,
                    down: true,
                    changed_ms: None,
                    pressed_ms: None,
                    held_ms: None,
                    seen_ms: None,
                });
            }
        }
        out.push_str("FG2 ARMED ");
        push_hex(out, &digest);
        if self.armed.as_ref().is_some_and(|a| a.takes_pictures(self.template.is_some())) {
            out.push_str(" face");
        }
        out.push('\n');
    }

    /// Takes a piece of a picture: `FACE <offset> <hex>`.
    fn picture_piece(&mut self, offset: &str, hex: &str, out: &mut String) {
        let enrolled = self.template.is_some();
        let Some(request) = self.armed.as_ref().filter(|a| a.takes_pictures(enrolled)).map(|a| a.request) else {
            out.push_str("FG2 ERR no request that takes a picture\n");
            return;
        };
        if self.looking || self.job.is_some() {
            out.push_str("FG2 ERR still looking at the last picture\n");
            return;
        }
        let offset = offset.parse::<usize>().ok();
        if offset == Some(0) {
            self.picture.clear();
        }
        match (offset, parse_bytes(hex, FACE_CHUNK)) {
            (Some(at), Some(piece))
                if at == self.picture.len() && !piece.is_empty() && at + piece.len() <= PICTURE_LEN =>
            {
                self.picture.extend_from_slice(&piece)
            }
            _ => {
                self.picture.clear();
                out.push_str("FG2 ERR bad picture\n");
                return;
            }
        }
        match Box::<Picture>::try_from(core::mem::take(&mut self.picture).into_boxed_slice()) {
            Ok(picture) => {
                self.job = Some(FaceJob { request, picture });
                self.looking = true;
            }
            // not all of it yet
            Err(pieces) => {
                self.picture = pieces.into_vec();
                let _ = writeln!(out, "FG2 FACE more {}", self.picture.len());
            }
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
                let Some(path) = path.map_or(Some(Vec::new()), |hex| parse_bytes(hex, MAX_PATH)) else {
                    out.push_str("FG2 ERR bad path\n");
                    return;
                };
                let shown = printable(&path);
                self.arm(Ask::Sign { profile: p, path }, digest, shown, now_ms, out);
            }
            (Some("FACE"), Some(offset), Some(hex), None, None) => self.picture_piece(offset, hex, out),
            (Some(verb @ ("FACE-ENROLL" | "FACE-FORGET")), Some(hex), None, None, None) => {
                let Some(digest) = parse_hex::<DIGEST_LEN>(hex) else {
                    out.push_str("FG2 ERR bad digest\n");
                    return;
                };
                let ask = if verb == "FACE-ENROLL" { Ask::EnrolFace(Enrolment::new()) } else { Ask::ForgetFace };
                self.arm(ask, digest, String::new(), now_ms, out);
            }
            (Some("CANCEL"), None, None, None, None) => {
                if self.armed.is_some() {
                    self.end(out, "cancelled", Outcome::Cancelled);
                } else {
                    out.push_str("FG2 ERR nothing to cancel\n");
                }
            }
            _ => out.push_str("FG2 ERR unknown command\n"),
        }
    }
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

/// Bytes that a command carries as hex: a path, a piece of a picture. `None`
/// if it is not hex, or of more than `max` bytes.
fn parse_bytes(hex: &str, max: usize) -> Option<Vec<u8>> {
    let hex = hex.as_bytes();
    if hex.len() % 2 != 0 || hex.len() > 2 * max {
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

pub mod face;
/// The screen: the I2C interface to it, the picture, the controller's driver
/// and what is shown when.
pub mod display;
pub mod frame;
pub mod screen;
pub mod ssd1306;
/// Models of the board's hardware, for the simulator and the tests; never
/// built into the firmware.
#[cfg(any(test, feature = "sim"))]
pub mod sim;

#[cfg(test)]
mod tests {
    use ed25519_compact::{PublicKey, Signature};

    use super::face::testing::{OWNER, OWNER_AGAIN, STRANGER};
    use super::*;

    const SEEDS: [[u8; 32]; 2] = [[7; 32], [8; 32]];
    const D1: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const D2: &str = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// A request armed at time 0.
    fn armed(profile: &str, digest: &str) -> Dongle {
        let mut d = Dongle::new(SEEDS, None);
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
        let mut d = Dongle::new(SEEDS, None);
        let sample = Duration::from_millis(10);
        assert_eq!(next_wait(&d, 40, Some(100), sample), Some(Duration::from_millis(60)));
        assert_eq!(next_wait(&d, 40, None, sample), None);

        d.receive(format!("FG2 SIGN personal {D1}\n").as_bytes(), 0);
        assert_eq!(next_wait(&d, 40, Some(100), sample), Some(sample));
    }

    #[test]
    fn sign_may_carry_the_path_to_show() {
        // "/a b", then bytes that are not printable ASCII
        let mut d = Dongle::new(SEEDS, None);
        let reply = d.receive(format!("FG2 SIGN work {D1} 2f612062c3a90a\n").as_bytes(), 5);
        assert_eq!(reply, format!("FG2 ARMED {D1}\n"));
        let Status::Waiting { what: What::Sign(1), face: Face::NotAsked, path: "/a b???", waited_ms: 15, held_ms: None, .. } =
            d.status(20)
        else {
            panic!("{:?}", d.status(20));
        };

        // as long as it may be
        let mut d = Dongle::new(SEEDS, None);
        let reply = d.receive(format!("FG2 SIGN work {D1} {}\n", "61".repeat(MAX_PATH)).as_bytes(), 0);
        assert_eq!(reply, format!("FG2 ARMED {D1}\n"));

        // without one, as older daemons ask
        let mut d = Dongle::new(SEEDS, None);
        d.receive(format!("FG2 SIGN work {D1}\n").as_bytes(), 0);
        assert!(matches!(d.status(0), Status::Waiting { path: "", .. }));

        for bad in ["2f6", "2fzz", &"61".repeat(MAX_PATH + 1)] {
            let mut d = Dongle::new(SEEDS, None);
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
        let mut d = Dongle::new(SEEDS, None);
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
        let mut d = Dongle::new(SEEDS, None);
        d.receive(format!("FG2 SIGN personal {D1} {KAT_PATH}\n").as_bytes(), 0);
        assert_eq!(hold(&mut d, 10), format!("FG2 SIG {D1} {KAT_PATH_SIG}\n"));
    }
    const KAT_PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const KAT_SIG: &str = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8\
                           0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
    const KAT_PATH: &str = "2f686f6d652f6d652f2e7373682f69645f65643235353139";
    const KAT_PATH_SIG: &str = "a95c1fd405f8db78773a0c902ca4b392cb23979c42ed35dfef9cd16cdf169e6e\
                                dd09d96e900dbb9d1bc6240b0a704f108cc0756073db4f599c993511df281b05";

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
        let mut d = Dongle::new(SEEDS, None);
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
        let mut d = Dongle::new(SEEDS, None);
        assert_eq!(d.receive(b"\r\n\nFG2 PUB", 0), "");
        assert_eq!(
            d.receive(b"KEY personal\r\nFG2 CANCEL\n", 0),
            format!("FG2 PUBKEY personal {KAT_PUBKEY}\nFG2 ERR nothing to cancel\n")
        );
    }

    #[test]
    fn bad_input_is_refused() {
        let mut d = Dongle::new(SEEDS, None);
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

    // ------------------------------------------------------- the face check

    /// A dongle on which the face of `OWNER` is enrolled.
    fn enrolled() -> Dongle {
        let mut enrolment = Enrolment::new();
        enrolment.add(&face::embed(OWNER));
        Dongle::new(SEEDS, Some(enrolment.template()))
    }

    /// Such a dongle, with a request armed at time 0.
    fn armed_for_a_face(digest: &str) -> Dongle {
        let mut d = enrolled();
        let reply = d.receive(format!("FG2 SIGN personal {digest}\n").as_bytes(), 0);
        assert_eq!(reply, format!("FG2 ARMED {digest} face\n"));
        d
    }

    /// `FACE` with `len` bytes of a picture, all the same grey.
    fn piece(offset: usize, len: usize) -> Vec<u8> { format!("FG2 FACE {offset} {}\n", "80".repeat(len)).into_bytes() }

    /// Sends a picture, piece by piece as the daemon does. Returns the
    /// answer to the last piece.
    fn send(d: &mut Dongle, picture: &Picture, t: u64) -> String {
        let mut reply = String::new();
        for (i, bytes) in picture.chunks(FACE_CHUNK).enumerate() {
            let mut line = format!("FG2 FACE {} ", i * FACE_CHUNK);
            push_hex(&mut line, bytes);
            line.push('\n');
            reply = d.receive(line.as_bytes(), t);
            let sent = i * FACE_CHUNK + bytes.len();
            if sent < PICTURE_LEN {
                assert_eq!(reply, format!("FG2 FACE more {sent}\n"));
            }
        }
        reply
    }

    /// Sends a picture and looks at it, as the firmware does. Returns what
    /// the dongle says once it has.
    fn show(d: &mut Dongle, picture: &Picture, t: u64) -> String {
        assert_eq!(send(d, picture, t), "", "the last piece is answered once the picture has been looked at");
        let job = d.take_face_job().expect("a picture to look at");
        assert!(d.take_face_job().is_none());
        d.face_done(job.request, &face::embed(&job.picture), t)
    }

    #[test]
    fn with_a_face_enrolled_the_button_alone_does_not_sign() {
        let mut d = armed_for_a_face(D1);
        assert!(matches!(d.status(0), Status::Waiting { face: Face::Wanted, .. }));
        // the press is long enough, and is let go
        assert_eq!(hold(&mut d, 10), "");
        let Status::Waiting { face: Face::Wanted, held_ms: Some(APPROVE_PRESS_MS), .. } = d.status(3000) else {
            panic!("{:?}", d.status(3000));
        };

        // it waits for the face, but not for ever: the press was complete at 2060
        let mut t = 2210;
        assert_eq!(sample(&mut d, &mut t, false, 2060 + FACE_WAIT_MS - 2210), "");
        assert_eq!(sample(&mut d, &mut t, false, 20), format!("FG2 DENY {D1} face\n"));
        assert_eq!(d.take_outcome(), Some(Outcome::NoFace));
        assert!(!d.is_armed());
    }

    #[test]
    fn the_enrolled_face_and_the_button_sign_in_either_order() {
        // the face, then the button
        let mut d = armed_for_a_face(D1);
        assert_eq!(show(&mut d, OWNER_AGAIN, 100), "FG2 FACE match\n");
        assert!(matches!(d.status(100), Status::Waiting { face: Face::Seen, .. }));
        let reply = hold(&mut d, 200);
        assert!(verify(&d, 0, D1, &reply, CONTEXT));
        assert_eq!(d.take_outcome(), Some(Outcome::Signed(0)));

        // the button, let go again, then the face
        let mut d = armed_for_a_face(D1);
        assert_eq!(hold(&mut d, 10), "");
        let reply = show(&mut d, OWNER_AGAIN, 3000);
        let signature = reply.strip_prefix("FG2 FACE match\n").expect("what the picture showed, first");
        assert!(verify(&d, 0, D1, signature, CONTEXT));
        assert!(!d.is_armed());
    }

    #[test]
    fn another_face_does_not_sign() {
        let mut d = armed_for_a_face(D1);
        assert_eq!(show(&mut d, STRANGER, 100), "FG2 FACE nomatch\n");
        assert!(matches!(d.status(100), Status::Waiting { face: Face::Wanted, .. }));
        assert_eq!(hold(&mut d, 200), "");
        assert_eq!(show(&mut d, STRANGER, 3000), "FG2 FACE nomatch\n");
        assert_eq!(d.tick(false, 2250 + FACE_WAIT_MS), format!("FG2 DENY {D1} face\n"));
    }

    #[test]
    fn a_picture_counts_for_a_while_only() {
        // the press is complete 2050 ms after `hold` starts
        let mut d = armed_for_a_face(D1);
        assert_eq!(show(&mut d, OWNER, 0), "FG2 FACE match\n");
        assert!(hold(&mut d, FACE_FRESH_MS - 2100).starts_with("FG2 SIG "));

        let mut d = armed_for_a_face(D1);
        assert_eq!(show(&mut d, OWNER, 0), "FG2 FACE match\n");
        assert_eq!(hold(&mut d, FACE_FRESH_MS - 2000), "");
        assert!(matches!(d.status(FACE_FRESH_MS + 100), Status::Waiting { face: Face::Wanted, .. }));
        // whoever is there now has to be seen
        assert!(show(&mut d, OWNER, FACE_FRESH_MS + 1000).starts_with("FG2 FACE match\nFG2 SIG "));
    }

    #[test]
    fn a_short_press_denies_whatever_the_camera_saw() {
        let mut d = armed_for_a_face(D1);
        assert_eq!(show(&mut d, OWNER, 0), "FG2 FACE match\n");
        assert_eq!(tap(&mut d, 100), format!("FG2 DENY {D1} button\n"));
    }

    #[test]
    fn a_face_is_enrolled_from_pictures_and_a_press() {
        // the pictures, then the button
        let mut d = Dongle::new(SEEDS, None);
        assert_eq!(d.receive(format!("FG2 FACE-ENROLL {D1}\n").as_bytes(), 0), format!("FG2 ARMED {D1} face\n"));
        for taken in 1..=ENROL_PICTURES {
            assert_eq!(d.status(0), Status::Waiting {
                request: 1,
                what: What::EnrolFace,
                face: Face::Taken(taken - 1),
                path: "",
                waited_ms: 0,
                held_ms: None
            });
            assert_eq!(show(&mut d, OWNER, 0), format!("FG2 FACE taken {taken}\n"));
        }
        // one more than it takes is not taken
        assert_eq!(show(&mut d, STRANGER, 0), format!("FG2 FACE taken {ENROL_PICTURES}\n"));
        assert_eq!(d.take_new_template(), None);
        assert_eq!(hold(&mut d, 10), format!("FG2 FACE-ENROLLED {D1}\n"));
        assert_eq!(d.take_outcome(), Some(Outcome::FaceEnrolled));
        let template = d.take_new_template().expect("a new template").expect("a face");
        assert_eq!(d.take_new_template(), None);

        // from now on the dongle asks for that face
        assert_eq!(d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5000), format!("FG2 ARMED {D2} face\n"));
        assert_eq!(show(&mut d, STRANGER, 5000), "FG2 FACE nomatch\n");
        assert_eq!(show(&mut d, OWNER_AGAIN, 5000), "FG2 FACE match\n");
        // also after it has been unplugged
        let mut d = Dongle::new(SEEDS, Some(template));
        assert_eq!(d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 0), format!("FG2 ARMED {D2} face\n"));

        // the button, then the pictures
        let mut d = Dongle::new(SEEDS, None);
        d.receive(format!("FG2 FACE-ENROLL {D1}\n").as_bytes(), 0);
        assert_eq!(hold(&mut d, 10), "");
        for taken in 1..ENROL_PICTURES {
            assert_eq!(show(&mut d, OWNER, 3000), format!("FG2 FACE taken {taken}\n"));
        }
        assert_eq!(show(&mut d, OWNER, 3000), format!("FG2 FACE taken {ENROL_PICTURES}\nFG2 FACE-ENROLLED {D1}\n"));

        // too few pictures by the time the press has waited long enough
        let mut d = Dongle::new(SEEDS, None);
        d.receive(format!("FG2 FACE-ENROLL {D1}\n").as_bytes(), 0);
        assert_eq!(show(&mut d, OWNER, 0), "FG2 FACE taken 1\n");
        assert_eq!(hold(&mut d, 10), "");
        assert_eq!(d.tick(false, 2060 + FACE_WAIT_MS), format!("FG2 DENY {D1} face\n"));
        assert_eq!(d.take_new_template(), None);

        // a short press enrols nothing
        let mut d = Dongle::new(SEEDS, None);
        d.receive(format!("FG2 FACE-ENROLL {D1}\n").as_bytes(), 0);
        assert_eq!(tap(&mut d, 10), format!("FG2 DENY {D1} button\n"));
        assert_eq!(d.take_new_template(), None);
    }

    #[test]
    fn enrolling_again_replaces_the_face() {
        let mut d = enrolled();
        assert_eq!(d.receive(format!("FG2 FACE-ENROLL {D1}\n").as_bytes(), 0), format!("FG2 ARMED {D1} face\n"));
        for _ in 0..ENROL_PICTURES {
            show(&mut d, STRANGER, 0);
        }
        assert_eq!(hold(&mut d, 10), format!("FG2 FACE-ENROLLED {D1}\n"));
        d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5000);
        assert_eq!(show(&mut d, OWNER, 5000), "FG2 FACE nomatch\n");
        assert_eq!(show(&mut d, STRANGER, 5000), "FG2 FACE match\n");
    }

    #[test]
    fn forgetting_the_face_takes_the_button_and_brings_back_the_button_alone() {
        // with none enrolled, there is none after, either
        let mut d = Dongle::new(SEEDS, None);
        assert_eq!(d.receive(format!("FG2 FACE-FORGET {D1}\n").as_bytes(), 0), format!("FG2 ARMED {D1}\n"));
        assert_eq!(hold(&mut d, 10), format!("FG2 FACE-FORGOTTEN {D1}\n"));
        assert_eq!(d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5000), format!("FG2 ARMED {D2}\n"));

        let mut d = enrolled();
        assert_eq!(d.receive(format!("FG2 FACE-FORGET {D1}\n").as_bytes(), 0), format!("FG2 ARMED {D1}\n"));
        assert!(matches!(d.status(0), Status::Waiting { what: What::ForgetFace, face: Face::NotAsked, .. }));
        assert_eq!(tap(&mut d, 10), format!("FG2 DENY {D1} button\n"));
        assert_eq!(d.take_new_template(), None);

        d.receive(format!("FG2 FACE-FORGET {D1}\n").as_bytes(), 1000);
        assert_eq!(hold(&mut d, 1010), format!("FG2 FACE-FORGOTTEN {D1}\n"));
        assert_eq!(d.take_outcome(), Some(Outcome::FaceForgotten));
        assert_eq!(d.take_new_template(), Some(None));

        assert_eq!(d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 5000), format!("FG2 ARMED {D2}\n"));
        assert!(hold(&mut d, 5010).starts_with("FG2 SIG "));
    }

    #[test]
    fn a_picture_is_taken_only_for_a_request_that_wants_one() {
        let nobody_asked = "FG2 ERR no request that takes a picture\n";
        // no request
        let mut d = enrolled();
        assert_eq!(d.receive(&piece(0, 16), 0), nobody_asked);
        // a request on a dongle without a face, which signs with the button alone
        let mut d = armed("personal", D1);
        assert_eq!(d.receive(&piece(0, 16), 0), nobody_asked);
        // a request to forget the face
        let mut d = enrolled();
        d.receive(format!("FG2 FACE-FORGET {D1}\n").as_bytes(), 0);
        assert_eq!(d.receive(&piece(0, 16), 0), nobody_asked);
        // a request that is over
        let mut d = armed_for_a_face(D1);
        d.receive(b"FG2 CANCEL\n", 0);
        assert_eq!(d.receive(&piece(0, 16), 0), nobody_asked);
    }

    #[test]
    fn a_picture_arrives_in_order_or_starts_over() {
        let bad = "FG2 ERR bad picture\n";
        let mut d = armed_for_a_face(D1);
        assert_eq!(d.receive(&piece(0, FACE_CHUNK), 0), format!("FG2 FACE more {FACE_CHUNK}\n"));
        // not where the picture has got to: all of it is dropped
        assert_eq!(d.receive(&piece(100, 16), 0), bad);
        assert_eq!(d.receive(&piece(FACE_CHUNK, 16), 0), bad);
        // a piece at 0 starts a picture, whatever came before
        assert_eq!(d.receive(&piece(0, 16), 0), "FG2 FACE more 16\n");
        assert_eq!(d.receive(&piece(0, 32), 0), "FG2 FACE more 32\n");
        // more than a line may carry, half a byte, not hex, no offset, nothing
        assert_eq!(d.receive(&piece(32, FACE_CHUNK + 1), 0), bad);
        for line in ["FG2 FACE 0 808", "FG2 FACE 0 zz", "FG2 FACE x 80", "FG2 FACE -1 80"] {
            assert_eq!(d.receive(format!("{line}\n").as_bytes(), 0), bad, "{line}");
        }
        assert_eq!(d.receive(b"FG2 FACE 0\n", 0), "FG2 ERR unknown command\n");

        // past the end of the picture
        let mut at = 0;
        while at + FACE_CHUNK < PICTURE_LEN {
            d.receive(&piece(at, FACE_CHUNK), 0);
            at += FACE_CHUNK;
        }
        assert_eq!(d.receive(&piece(at, PICTURE_LEN - at + 1), 0), bad);
        assert!(d.take_face_job().is_none());
    }

    #[test]
    fn one_picture_is_looked_at_at_a_time() {
        let busy = "FG2 ERR still looking at the last picture\n";
        let mut d = armed_for_a_face(D1);
        assert_eq!(send(&mut d, STRANGER, 0), "");
        assert_eq!(d.receive(&piece(0, 16), 0), busy);
        let job = d.take_face_job().unwrap();
        assert_eq!(d.receive(&piece(0, 16), 0), busy);
        assert_eq!(d.face_done(job.request, &face::embed(&job.picture), 0), "FG2 FACE nomatch\n");
        assert_eq!(d.receive(&piece(0, 16), 0), "FG2 FACE more 16\n");
    }

    #[test]
    fn a_picture_counts_for_the_request_it_was_sent_for_and_no_other() {
        let mut d = armed_for_a_face(D1);
        assert_eq!(send(&mut d, OWNER, 0), "");
        let job = d.take_face_job().unwrap();
        // another request takes its place while the picture is looked at
        let reply = d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 10);
        assert_eq!(reply, format!("FG2 DENY {D1} replaced\nFG2 ARMED {D2} face\n"));
        assert_eq!(d.face_done(job.request, &face::embed(&job.picture), 20), "");
        assert!(matches!(d.status(20), Status::Waiting { face: Face::Wanted, .. }));
        assert_eq!(hold(&mut d, 30), "");

        // half a picture for the request before is not the start of one for this
        let mut d = armed_for_a_face(D1);
        d.receive(&piece(0, FACE_CHUNK), 0);
        d.receive(format!("FG2 SIGN personal {D2}\n").as_bytes(), 10);
        assert_eq!(d.receive(&piece(FACE_CHUNK, 16), 10), "FG2 ERR bad picture\n");
    }

    #[test]
    fn the_host_is_told_whether_a_picture_matched_and_the_log_how_nearly() {
        let d = enrolled();
        // a template keeps the direction of a picture to about one part in a hundred
        assert!(d.similarity_to_enrolled(&face::embed(OWNER)).unwrap() >= 990);
        assert!(d.similarity_to_enrolled(&face::embed(STRANGER)).unwrap() < 900);
        assert_eq!(Dongle::new(SEEDS, None).similarity_to_enrolled(&face::embed(OWNER)), None);
    }
}
