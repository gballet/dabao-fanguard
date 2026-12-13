//! The dongle without the board: runs the same protocol, button, signing and
//! face-check code as the firmware, for testing the daemon.
//!
//!   fanguard-dongle-sim SEED_FILE BUTTON_FILE [SCREEN_FILE]
//!
//! The protocol runs on stdin/stdout; put it behind a terminal with, e.g.,
//!   socat PTY,link=/run/fanguard-sim,raw,echo=0 EXEC:"fanguard-dongle-sim seed button"
//! SEED_FILE holds the 32-byte key seed of each profile, one per line, as 64
//! hex digits; it is created from the system's random number generator if
//! missing. BUTTON_FILE stands in for the button pin: the button is down
//! while the file starts with '1' (`echo 1 > button`). The enrolled face, if
//! there is one, is kept next to the seeds, in SEED_FILE.face.
//!
//! SCREEN_FILE (or, without it, $FANGUARD_DONGLE_SCREEN) receives what the
//! display shows, after every I2C write that changes it: as text, or as a PBM
//! image if the name ends in .pbm. Watch it with `watch -n 0.2 cat screen`,
//! or in PowerShell with
//! `while (1) { Clear-Host; Get-Content -Encoding UTF8 screen; sleep -m 200 }`.
//! The display is a model of its SSD1306 controller (see
//! fanguard_dongle_core::sim::ssd1306), driven by the firmware's own screen
//! code; messages about the commands it gets go to stderr.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fanguard_dongle_core::display::{I2cWrite, SCREEN_HEIGHT};
use fanguard_dongle_core::face::{self, Embedding};
use fanguard_dongle_core::screen::Screen;
use fanguard_dongle_core::sim::ssd1306::{Nack, Ssd1306};
use fanguard_dongle_core::{next_wait, parse_hex, push_hex, Dongle, PROFILES};

const SAMPLE: Duration = Duration::from_millis(10);

fn load_seeds(path: &str) -> std::io::Result<[[u8; 32]; PROFILES.len()]> {
    let mut seeds = [[0u8; 32]; PROFILES.len()];
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut lines = text.lines();
            for seed in &mut seeds {
                *seed = lines.next().and_then(|line| parse_hex(line.trim())).ok_or_else(|| {
                    std::io::Error::other(format!("{path}: expected {} lines of 64 hex digits", PROFILES.len()))
                })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut hex = String::new();
            for seed in &mut seeds {
                fill_random(seed)?;
                push_hex(&mut hex, seed);
                hex.push('\n');
            }
            std::fs::write(path, hex)?;
        }
        Err(e) => return Err(e),
    }
    Ok(seeds)
}

#[cfg(not(windows))]
fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(windows)]
fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(alg: *mut core::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x2;
    let len = u32::try_from(buf.len()).map_err(std::io::Error::other)?;
    // SAFETY: `buf` is valid for writes of `len` bytes; no algorithm handle
    // is needed with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
    let status = unsafe { BCryptGenRandom(core::ptr::null_mut(), buf.as_mut_ptr(), len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status != 0 {
        return Err(std::io::Error::other(format!("BCryptGenRandom: NTSTATUS {status:#x}")));
    }
    Ok(())
}

fn button_down(path: &str) -> bool {
    let mut first = [0u8; 1];
    matches!(std::fs::File::open(path).and_then(|mut f| f.read(&mut first)), Ok(1) if first[0] == b'1')
}

/// The display, as the screen code sees I2C bus 0 on the board: a model of
/// its controller, drawn to a file after every write that changes the picture.
struct SimScreen {
    panel: Ssd1306,
    path: Option<PathBuf>,
    shown: String,
}

impl SimScreen {
    fn new(path: Option<PathBuf>) -> std::io::Result<Self> {
        let mut screen = SimScreen { panel: Ssd1306::new(SCREEN_HEIGHT), path, shown: String::new() };
        screen.draw()?;
        Ok(screen)
    }

    fn draw(&mut self) -> std::io::Result<()> {
        for msg in self.panel.take_log() {
            eprintln!("fanguard-dongle-sim: screen: {msg}");
        }
        let Some(path) = &self.path else { return Ok(()) };
        let picture = match path.extension() {
            Some(ext) if ext == "pbm" => self.panel.render_pbm(),
            _ => self.panel.render_text(),
        };
        if picture != self.shown {
            // written aside and renamed, so a reader never sees half a picture
            let mut tmp = path.clone().into_os_string();
            tmp.push(".new");
            std::fs::write(&tmp, &picture)?;
            replace(tmp.as_ref(), path)?;
            self.shown = picture;
        }
        Ok(())
    }
}

/// Renames `from` over `to`. Windows refuses while a reader has `to` open, as
/// a viewer that polls the screen file does for a moment each time: try again
/// for up to half a second.
fn replace(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            done => return done,
        }
    }
}

impl I2cWrite for SimScreen {
    type Error = Nack;

    fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), Nack> {
        let result = self.panel.write(addr, bytes);
        if let Err(e) = self.draw() {
            eprintln!("fanguard-dongle-sim: screen: {e}");
        }
        result
    }
}

/// The enrolled face, where the firmware keeps it in the chip's key slots:
/// here a file, of its numbers as hex. No file: no face.
fn load_template(path: &str) -> std::io::Result<Option<Embedding>> {
    match std::fs::read_to_string(path) {
        Ok(text) => match parse_hex::<{ face::EMBEDDING_LEN }>(text.trim()) {
            Some(bytes) => Ok(Some(bytes.map(|b| b as i8))),
            None => Err(std::io::Error::other(format!("{path}: expected {} hex digits", 2 * face::EMBEDDING_LEN))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn store_template(path: &str, template: Option<Embedding>) -> std::io::Result<()> {
    match template {
        Some(template) => {
            let mut hex = String::new();
            push_hex(&mut hex, &template.map(|v| v as u8));
            hex.push('\n');
            std::fs::write(path, hex)
        }
        None => std::fs::remove_file(path),
    }
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (seed_file, button_file, screen_file) = match args.as_slice() {
        [_, seed, button] => (seed, button, std::env::var_os("FANGUARD_DONGLE_SCREEN").filter(|f| !f.is_empty())),
        [_, seed, button, screen] => (seed, button, Some(screen.into())),
        _ => {
            eprintln!("usage: fanguard-dongle-sim SEED_FILE BUTTON_FILE [SCREEN_FILE]");
            std::process::exit(2);
        }
    };
    let face_file = format!("{seed_file}.face");
    let mut dongle = Dongle::new(load_seeds(seed_file)?, load_template(&face_file)?);
    let mut screen = Screen::new(SimScreen::new(screen_file.map(PathBuf::from))?, 0);
    // When the screen needs a turn though the host is silent.
    let mut wake_ms = screen.update(&mut dongle, 0);

    // stdin is read on its own thread, so the button can be sampled meanwhile.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = std::io::stdin().read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let start = Instant::now();
    let mut stdout = std::io::stdout();
    loop {
        let now_ms = start.elapsed().as_millis() as u64;
        let wait = next_wait(&dongle, now_ms, wake_ms, SAMPLE);
        let received = match wait {
            Some(wait) => match rx.recv_timeout(wait) {
                Ok(bytes) => Some(bytes),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            },
            None => match rx.recv() {
                Ok(bytes) => Some(bytes),
                Err(_) => return Ok(()),
            },
        };
        let now_ms = start.elapsed().as_millis() as u64;
        let mut reply = String::new();
        if let Some(bytes) = received {
            reply.push_str(&dongle.receive(&bytes, now_ms));
        }
        // The firmware looks at a picture on another thread, as it takes the
        // chip a while. Here it takes no time worth the trouble.
        if let Some(job) = dongle.take_face_job() {
            let seen = face::embed(&job.picture);
            if let Some(similarity) = dongle.similarity_to_enrolled(&seen) {
                eprintln!("fanguard-dongle-sim: face: similarity {similarity} of 1000");
            }
            reply.push_str(&dongle.face_done(job.request, &seen, now_ms));
        }
        reply.push_str(&dongle.tick(button_down(button_file), now_ms));
        if let Some(template) = dongle.take_new_template() {
            store_template(&face_file, template)?;
        }
        if !reply.is_empty() {
            stdout.write_all(reply.as_bytes())?;
            stdout.flush()?;
        }
        // After the reply: the host does not wait for the screen.
        wake_ms = screen.update(&mut dongle, now_ms);
    }
}
