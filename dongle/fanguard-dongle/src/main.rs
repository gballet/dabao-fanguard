//! fanguard dongle firmware for the Dabao board (Xous).
//!
//! Wiring: a push button between PB1 (header pin 29) and GND (header pin 28,
//! right next to it). The pin has its pull-up enabled, so it reads low while
//! the button is pressed. Bridging the two pins with a paperclip does the same.
//! The screen, an SSD1306 OLED module, is on I2C bus 0: SCL on PB11 (pin 27),
//! SDA on PB12 (pin 26), 3V3 (pin 36) and GND (pin 25). The dongle works
//! without it.
//!
//! The protocol, the button logic, the signature and the screen's driver are
//! in fanguard-dongle-core; this file connects them to USB serial, the pin,
//! the I2C bus, the key slots and the random number generator.
//!
//! With the `bench` feature, bench.rs runs instead: it measures what an
//! approval costs on the board, and uses little of what is here.

#![cfg_attr(feature = "bench", allow(dead_code, unused_imports))]

#[cfg(feature = "bench")]
mod bench;

use std::sync::mpsc;
use std::time::{Duration, Instant};

use bao1x_api::iox::IoxHal;
use bao1x_api::{I2cApi, I2cResult, IoGpio, IoSetup, IoxDir, IoxEnable, IoxFunction, IoxPort, IoxValue};
use fanguard_dongle_core::display::I2cWrite;
use fanguard_dongle_core::screen::Screen;
use fanguard_dongle_core::{next_wait, Dongle, Signer, PROFILES, SIGNER_STACK};
use usb_bao1x::UsbHid;

const BUTTON_PORT: IoxPort = IoxPort::PB;
const BUTTON_PIN: u8 = 1;
const SAMPLE: Duration = Duration::from_millis(10);

/// Application key slots (32 bytes each): for each profile, its key seed and
/// then a marker that says the seed was written completely. The first pair
/// is where the single key of earlier firmware lives, so that key stays the
/// personal one.
const FIRST_SLOT: usize = 64;
const MARK: &[u8; 32] = b"fanguard-dongle seed v1 written\0";

/// Returns the Ed25519 seed of the profile with this index, creating it on
/// first boot. In developer mode these slots are readable by any firmware
/// flashed onto the chip.
fn load_or_create_seed(xns: &xous_names::XousNames, profile: usize) -> [u8; 32] {
    let (seed_slot, mark_slot) = (FIRST_SLOT + 2 * profile, FIRST_SLOT + 2 * profile + 1);
    let keys = keystore::Keystore::new(xns);
    if matches!(keys.read_app_key(mark_slot), Ok(mark) if &mark == MARK) {
        return keys.read_app_key(seed_slot).expect("cannot read the key seed");
    }
    log::info!("no {} key yet, generating one", PROFILES[profile]);
    let mut trng = bao1x_hal_service::trng::Trng::new(xns).expect("cannot reach the TRNG");
    let mut seed = [0u8; 32];
    trng.fill_bytes_via_next(&mut seed);
    keys.write_app_key(seed_slot, &seed).expect("cannot store the key seed");
    let stored = keys.read_app_key(seed_slot).expect("cannot read back the key seed");
    assert!(stored == seed, "key seed did not read back as written");
    keys.write_app_key(mark_slot, MARK).expect("cannot store the key marker");
    seed
}

/// The most that `send` hands to USB serial at once: less than a packet (512
/// bytes at high speed), so that it goes out as one.
const SEND_PIECE: usize = 511;
/// How long `send` leaves the host to fetch a piece before the next one.
const SEND_PAUSE: Duration = Duration::from_millis(1);

/// Sends `reply` a piece at a time and returns how many bytes of it were
/// sent. xous-core's USB driver has room for one packet of the serial port's
/// output and takes the next one whether or not the host has fetched that:
/// an approval, 56 KB, handed over in one go arrived with nearly a third of
/// its packets twice, and the daemon refused it.
fn send(usb: &UsbHid, reply: &str) -> usize {
    let mut sent = 0;
    for piece in reply.as_bytes().chunks(SEND_PIECE) {
        if sent != 0 {
            std::thread::sleep(SEND_PAUSE);
        }
        let mut rest = piece;
        while !rest.is_empty() {
            match usb.serial_send(rest) {
                // 0: no host is listening; there is nobody to tell.
                Ok(0) | Err(_) => return sent,
                Ok(n) => {
                    rest = &rest[n..];
                    sent += n;
                }
            }
        }
    }
    sent
}

/// I2C bus 0, through the I2C server of the HAL service, which has set up
/// its pins and clock.
struct I2cBus(bao1x_hal::i2c::I2c);

impl I2cWrite for I2cBus {
    type Error = ();

    fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), ()> {
        // A control byte alone has nothing to carry, and i2c_write takes the
        // first byte after the address apart from the rest.
        let Some((&first, rest)) = bytes.split_first() else { return Ok(()) };
        if rest.is_empty() {
            return Ok(());
        }
        match self.0.i2c_write(addr, first, rest) {
            // bao1x-hal's i2c_write answers with the length of `data`, not
            // counting the address byte. A short write would leave the panel
            // with a mixed picture; the driver resends only what differs from
            // the last whole frame.
            Ok(I2cResult::Ack(n)) if n == rest.len() => Ok(()),
            Ok(I2cResult::Ack(n)) => {
                log::warn!("I2C wrote {n} of {} screen bytes", rest.len());
                Err(())
            }
            _ => Err(()),
        }
    }
}

#[cfg(feature = "bench")]
fn main() -> ! { bench::main() }

#[cfg(not(feature = "bench"))]
fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("fanguard dongle, PID {}", xous::process::id());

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

    let mut dongle = Dongle::new(core::array::from_fn(|profile| load_or_create_seed(&xns, profile)));

    // USB serial is read on its own thread, so the button can be sampled
    // while waiting for the host.
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let usb = UsbHid::new();
        loop {
            if tx.send(usb.serial_wait_ascii(Some('\n'))).is_err() {
                return;
            }
        }
    });

    // SLH-DSA signatures take long to make: on a thread of their own, so
    // the button and the host are attended to meanwhile.
    let signer = Signer::start(SIGNER_STACK).expect("cannot start the signing thread");
    let usb = UsbHid::new();
    let start = Instant::now();
    let mut screen = Screen::new(I2cBus(bao1x_hal::i2c::I2c::new()), 0);
    // When the screen needs a turn though the host is silent.
    let mut wake_ms = screen.update(&mut dongle, 0);
    if !screen.works() {
        log::warn!("no display answers on I2C bus 0; going on without one");
    }
    loop {
        let now_ms = start.elapsed().as_millis() as u64;
        let wait = next_wait(&dongle, now_ms, wake_ms, SAMPLE);
        let received = match wait {
            Some(wait) => match rx.recv_timeout(wait) {
                Ok(text) => Some(text),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("serial thread died"),
            },
            None => Some(rx.recv().expect("serial thread died")),
        };
        let now_ms = start.elapsed().as_millis() as u64;
        let mut reply = String::new();
        if let Some(text) = received {
            reply.push_str(&dongle.receive(text.as_bytes(), now_ms));
        }
        signer.turn(&mut dongle);
        if dongle.is_armed() {
            let pressed = iox.get_gpio_pin_value(BUTTON_PORT, BUTTON_PIN) == IoxValue::Low;
            reply.push_str(&dongle.tick(pressed, now_ms));
        }
        if !reply.is_empty() {
            send(&usb, &reply);
        }
        // After the reply: the host does not wait for the screen.
        wake_ms = screen.update(&mut dongle, now_ms);
    }
}
