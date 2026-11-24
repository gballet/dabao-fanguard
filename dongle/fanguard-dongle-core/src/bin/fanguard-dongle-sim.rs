//! The dongle without the board: runs the same protocol, button and signing
//! code as the firmware, for testing the daemon.
//!
//!   fanguard-dongle-sim SEED_FILE BUTTON_FILE
//!
//! The protocol runs on stdin/stdout; put it behind a terminal with, e.g.,
//!   socat PTY,link=/run/fanguard-sim,raw,echo=0 EXEC:"fanguard-dongle-sim seed button"
//! SEED_FILE holds the 32-byte key seed as 64 hex digits; it is created from
//! /dev/urandom if missing. BUTTON_FILE stands in for the button pin: the
//! button is down while the file starts with '1' (`echo 1 > button`).

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fanguard_dongle_core::{parse_hex, push_hex, Dongle};

const SAMPLE: Duration = Duration::from_millis(10);

fn load_seed(path: &str) -> std::io::Result<[u8; 32]> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_hex(text.trim())
            .ok_or_else(|| std::io::Error::other(format!("{path}: expected 64 hex digits"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
            let mut hex = String::new();
            push_hex(&mut hex, &seed);
            std::fs::write(path, hex + "\n")?;
            Ok(seed)
        }
        Err(e) => Err(e),
    }
}

fn button_down(path: &str) -> bool {
    let mut first = [0u8; 1];
    matches!(std::fs::File::open(path).and_then(|mut f| f.read(&mut first)), Ok(1) if first[0] == b'1')
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, seed_file, button_file] = args.as_slice() else {
        eprintln!("usage: fanguard-dongle-sim SEED_FILE BUTTON_FILE");
        std::process::exit(2);
    };
    let mut dongle = Dongle::new(load_seed(seed_file)?);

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
        let received = if dongle.is_armed() {
            match rx.recv_timeout(SAMPLE) {
                Ok(bytes) => Some(bytes),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        } else {
            match rx.recv() {
                Ok(bytes) => Some(bytes),
                Err(_) => return Ok(()),
            }
        };
        let now_ms = start.elapsed().as_millis() as u64;
        let mut reply = String::new();
        if let Some(bytes) = received {
            reply.push_str(&dongle.receive(&bytes, now_ms));
        }
        reply.push_str(&dongle.tick(button_down(button_file), now_ms));
        if !reply.is_empty() {
            stdout.write_all(reply.as_bytes())?;
            stdout.flush()?;
        }
    }
}
