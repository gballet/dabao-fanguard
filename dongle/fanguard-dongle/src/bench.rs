//! The dongle as a benchmark: what an approval costs on the board.
//!
//! The `bench` feature builds this in place of the firmware's own `main`
//! (`dongle/build.sh bench`), for a board with nothing wired to it. It speaks
//! the firmware's protocol and runs the firmware's loop, with these
//! differences:
//!
//! - No button. Every request is answered as if the button went down as soon
//!   as the dongle had seen it up, which takes the debounce time, and stayed
//!   down: each one is approved. The pin is still read at every turn, as the
//!   firmware does, so that the loop takes as much from the signing thread;
//!   what it reads is not used.
//! - No screen: the I2C bus is not touched.
//! - The keys are those of the known-answer test (`SEEDS`), not the board's.
//!   The key slots are neither read nor written, the answer to the test's
//!   request can be checked against `src/testdata`, and what this build
//!   signs approves nothing: no daemon has these keys enrolled.
//! - `FG2 REBOOT` restarts the chip. A board that waits in its bootloader
//!   when it starts (`bootwait`, as a new Dabao does) can then be flashed
//!   again without anybody touching it.
//!
//! After each approval comes a line of measurements, for `dongle/bench.sh`:
//!
//! ```text
//! FG2 BENCH sign_ms=<a> answer_ms=<b> send_ms=<c> sent=<d>/<e> stack=<f> heap=<g> keys_ms=<h>
//! ```
//!
//! - `sign_ms`: how long the signing thread took to make the SLH-DSA
//!   signature, the loop running beside it.
//! - `answer_ms`: from the arrival of `SIGN` to the answer being ready to
//!   send. Never less than the press takes: the debounce, then
//!   `APPROVE_PRESS_MS`.
//! - `send_ms`: how long sending the answer took; `sent`: how many of its
//!   bytes USB serial took, of how many.
//! - `stack`: the most bytes of its stack that the signing thread has had in
//!   use, from its start to the end of this signature.
//! - `heap`: the most bytes allocated at once between the arrival of `SIGN`
//!   and the end of sending, above what was allocated before. A block that
//!   is resized counts as the old one and the new one together.
//! - `keys_ms`: how long deriving the keys of both profiles took when the
//!   benchmark started; the firmware does the same at every start.
//!
//! One request at a time: a request that replaces another while that one is
//! being signed gets the other's `sign_ms` and `stack`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bao1x_api::iox::IoxHal;
use bao1x_api::{IoSetup, IoxDir, IoxEnable, IoxFunction};
use fanguard_dongle_core::{Dongle, PqJob, PqSig, DEBOUNCE_MS, SIGNER_STACK};
use usb_bao1x::UsbHid;

use crate::{send, BUTTON_PIN, BUTTON_PORT, SAMPLE};

/// The seeds of fanguard-dongle-core's tests, whose answers are known.
const SEEDS: [[u8; 32]; 2] = [[7; 32], [8; 32]];

/// Counts what is allocated, for `heap`.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static HEAP: Counting = Counting;

fn allocated(bytes: usize) {
    MOST.fetch_max(IN_USE.fetch_add(bytes, Relaxed) + bytes, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = System.alloc(layout);
        if !block.is_null() {
            allocated(layout.size());
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        System.dealloc(block, layout);
        IN_USE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let resized = System.realloc(block, layout, size);
        if !resized.is_null() {
            // As if it had moved: both blocks exist while it is copied.
            allocated(size);
            IN_USE.fetch_sub(layout.size(), Relaxed);
        }
        resized
    }
}

/// The stack of one thread, for `stack`: what the thread has not used yet is
/// filled with `PAINT`, and what no longer holds it afterwards was used.
struct Stack {
    lowest: usize,
    top: usize,
}

const PAINT: u32 = 0x5afe_c0de;

#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reads a register.
    unsafe { core::arch::asm!("mv {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    sp
}

impl Stack {
    /// The stack of the calling thread, which was started with `size` bytes
    /// of it. Xous's std maps that much, rounded up to whole pages, between
    /// two guard pages, and starts the thread at its top: so this is to be
    /// called before the thread has used a page of it, from a function whose
    /// frame is small.
    fn of_this_thread(size: usize) -> Stack {
        let top = (stack_pointer() | 4095) + 1;
        Stack { lowest: top - size.next_multiple_of(4096), top }
    }

    /// Fills what lies below the caller's frames.
    #[inline(never)]
    fn paint(&self) {
        let end = stack_pointer() & !3;
        let mut word = self.lowest as *mut u32;
        while (word as usize) < end {
            // SAFETY: mapped memory of this thread's stack, below every
            // frame in use: this function calls nothing, and nothing else
            // runs on this stack.
            unsafe {
                word.write_volatile(PAINT);
                word = word.add(1);
            }
        }
    }

    /// How many bytes from the top down have been used since `paint`.
    fn used(&self) -> usize {
        let mut word = self.lowest as *const u32;
        // SAFETY: mapped memory of this thread's stack.
        while (word as usize) < self.top && unsafe { word.read_volatile() } == PAINT {
            word = unsafe { word.add(1) };
        }
        self.top - word as usize
    }
}

/// What making one SLH-DSA signature took.
struct Signing {
    ms: u128,
    stack: usize,
}

/// As `Signer` of fanguard-dongle-core, with the same stack, but measured.
fn start_signer() -> (mpsc::Sender<PqJob>, mpsc::Receiver<(PqSig, Signing)>) {
    let (jobs, todo) = mpsc::channel::<PqJob>();
    let (done, made) = mpsc::channel();
    std::thread::Builder::new()
        .name("slh-dsa".into())
        .stack_size(SIGNER_STACK)
        .spawn(move || sign(Stack::of_this_thread(SIGNER_STACK), todo, done))
        .expect("cannot start the signing thread");
    (jobs, made)
}

/// The signing thread. Not inlined: signing may be inlined into this, and
/// its frame, of many pages, must not be that of the thread's first function
/// (see `Stack::of_this_thread`).
#[inline(never)]
fn sign(stack: Stack, todo: mpsc::Receiver<PqJob>, done: mpsc::Sender<(PqSig, Signing)>) {
    stack.paint();
    while let Ok(job) = todo.recv() {
        let began = Instant::now();
        let sig = job.run();
        let signing = Signing { ms: began.elapsed().as_millis(), stack: stack.used() };
        if done.send((sig, signing)).is_err() {
            return;
        }
    }
}

/// Sends a line of measurements. Unlike `send`, it waits for USB serial to
/// take it, for up to 5 seconds: the line has to arrive even if the answer
/// before it did not.
fn send_measurements(usb: &UsbHid, line: &str) {
    let mut rest = line.as_bytes();
    let give_up = Instant::now() + Duration::from_secs(5);
    while !rest.is_empty() && Instant::now() < give_up {
        match usb.serial_send(rest) {
            Ok(n) if n > 0 => rest = &rest[n..],
            _ => std::thread::sleep(SAMPLE),
        }
    }
}

/// Restarts the whole chip.
fn reboot(xns: &xous_names::XousNames) {
    // The server of xous-api-susres 0.9.69 and its opcodes RebootRequest and
    // RebootSocConfirm; that crate is not among the firmware's dependencies.
    let server = xns.request_connection_blocking("_Suspend/resume manager_").expect("cannot reach the reboot server");
    for opcode in [7, 8] {
        xous::send_message(server, xous::Message::new_scalar(opcode, 0, 0, 0, 0)).expect("cannot ask to reboot");
    }
}

pub fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("fanguard dongle benchmark, PID {}", xous::process::id());

    let hal = bao1x_hal_service::Hal::new();
    hal.set_preemption(true);
    let xns = xous_names::XousNames::new().unwrap();

    let iox = IoxHal::new();
    iox.setup_pin(
        BUTTON_PORT,
        BUTTON_PIN,
        Some(IoxDir::Input),
        Some(IoxFunction::Gpio),
        Some(IoxEnable::Enable), // schmitt trigger
        Some(IoxEnable::Enable), // pull-up
        None,
        None,
    );

    let began = Instant::now();
    let mut dongle = Dongle::new(SEEDS);
    let keys_ms = began.elapsed().as_millis();

    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let usb = UsbHid::new();
        loop {
            if tx.send(usb.serial_wait_ascii(Some('\n'))).is_err() {
                return;
            }
        }
    });
    let (jobs, made) = start_signer();
    let usb = UsbHid::new();
    let start = Instant::now();

    // Of the request that waits: when it arrived, what was allocated then,
    // and what its signature took, once it is made.
    let mut since_ms = 0;
    let mut heap_before = 0;
    let mut signing = None;
    // The button that is not there: since when the dongle has been shown it
    // up, and whether that has lasted for the debounce time, after which it
    // is down.
    let mut up_since_ms = None;
    let mut down = false;
    loop {
        let received = if dongle.is_armed() {
            match rx.recv_timeout(SAMPLE) {
                Ok(text) => Some(text),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("serial thread died"),
            }
        } else {
            Some(rx.recv().expect("serial thread died"))
        };
        let now_ms = start.elapsed().as_millis() as u64;
        let mut reply = String::new();
        if let Some(text) = received {
            if text.trim_end() == "FG2 REBOOT" {
                reboot(&xns);
            }
            reply.push_str(&dongle.receive(text.as_bytes(), now_ms));
        }
        if let Ok((sig, took)) = made.try_recv() {
            dongle.pq_done(sig);
            signing = Some(took);
        }
        if let Some(job) = dongle.pq_job() {
            // a request that was not there before
            since_ms = now_ms;
            heap_before = IN_USE.load(Relaxed);
            MOST.store(heap_before, Relaxed);
            signing = None;
            up_since_ms = None;
            down = false;
            jobs.send(job).expect("the signing thread died");
        }
        let mut answered = false;
        if dongle.is_armed() {
            let _ = iox.get_gpio_pin_value(BUTTON_PORT, BUTTON_PIN);
            reply.push_str(&dongle.tick(down, now_ms));
            down = down || now_ms - *up_since_ms.get_or_insert(now_ms) >= DEBOUNCE_MS;
            answered = !dongle.is_armed();
        }
        if reply.is_empty() {
            continue;
        }
        let sending = Instant::now();
        let sent = send(&usb, &reply);
        if let (true, Some(signing)) = (answered, &signing) {
            // On a line of its own, even after an answer cut short.
            send_measurements(
                &usb,
                &format!(
                    "\nFG2 BENCH sign_ms={} answer_ms={} send_ms={} sent={}/{} stack={} heap={} keys_ms={}\n",
                    signing.ms,
                    now_ms - since_ms,
                    sending.elapsed().as_millis(),
                    sent,
                    reply.len(),
                    signing.stack,
                    MOST.load(Relaxed) - heap_before,
                    keys_ms,
                ),
            );
        }
    }
}
