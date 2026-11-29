//! What screen code needs to talk to the dongle's display: an I2C write, and
//! the facts about the display.
//!
//! The display is a 128x64 SSD1306 OLED module at address 0x3C on I2C bus 0,
//! on the Dabao header: SCL to PB11 (pin 27), SDA to PB12 (pin 26), VCC to
//! 3V3 (pin 36), GND to GND (pin 25). Screen code written against
//! [`I2cWrite`] runs unchanged on the board and in the simulator:
//!
//! - the firmware implements it over Xous's I2C server (see below);
//! - the simulator and the tests use `sim::ssd1306::Ssd1306`, a model of the
//!   controller that keeps the picture in memory.
//!
//! # Talking to the SSD1306
//!
//! Every write starts with a control byte (datasheet 8.1.5.2):
//!
//! - [`CONTROL_COMMAND`] (0x00): the rest of the write is commands, including
//!   their arguments (`[0x00, 0xAE, 0xD5, 0x80]`);
//! - [`CONTROL_DATA`] (0x40): the rest of the write goes to display RAM
//!   (`[0x40, px, px, ...]`);
//! - with [`CONTROL_CO`] (0x80) set, only the next byte is covered, and
//!   another control byte follows it (`[0x80, 0xAF, 0xC0, px]`).
//!
//! A command and its arguments may be split over several writes.
//!
//! # Implementing it on Xous
//!
//! The bus belongs to the I2C server of `bao1x-hal-service`. It starts at
//! boot, whatever the app, puts PB11 and PB12 in their I2C function and runs
//! the bus at 400 kHz; the firmware leaves those two pins alone. They get no
//! pull-ups from the chip: the module's pull-ups hold the bus up.
//!
//! An app talks to that server through `bao1x_hal::i2c::I2c` (as
//! dabao-console's `i2cdetect` does), which needs `bao1x-hal` among the
//! firmware's dependencies and in `Cargo.lock` (`dongle/xous-core.patch`).
//! Its `I2cApi::i2c_write(dev, adr, data)` sends START, the 7-bit address
//! `dev` with the write bit, the byte `adr`, `data`, then STOP. So the first
//! byte of `bytes` (the control byte) goes as `adr`. The driver under it
//! asserts that `data` is shorter than 256 bytes: a write here may carry at
//! most 256 bytes, control byte included, and a whole frame (1024 bytes of
//! display RAM) takes several.
//!
//! ```ignore
//! struct DongleI2c(bao1x_hal::i2c::I2c);
//!
//! impl I2cWrite for DongleI2c {
//!     type Error = ();
//!     fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), ()> {
//!         let Some((&control, rest)) = bytes.split_first() else { return Ok(()) };
//!         match self.0.i2c_write(addr, control, rest) {
//!             Ok(bao1x_api::I2cResult::Ack(_)) => Ok(()),
//!             _ => Err(()),
//!         }
//!     }
//! }
//! ```

/// I2C write transactions: START, the address with the write bit, the bytes,
/// STOP. The same shape as embedded-hal's `I2c::write`, so an adapter to or
/// from it is a few lines.
pub trait I2cWrite {
    type Error;

    /// Writes `bytes` to the device at the 7-bit address `addr`, e.g.
    /// [`SSD1306_ADDR`]. An error means the device did not acknowledge.
    fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), Self::Error>;
}

/// 7-bit I2C address of the display (0x78 on the wire, with the write bit).
pub const SSD1306_ADDR: u8 = 0x3C;
/// I2C bus the display is on.
pub const SSD1306_BUS: u8 = 0;

/// Panel size in pixels. Change the height to 32 for a 128x32 panel (same
/// address); the simulator follows.
pub const SCREEN_WIDTH: usize = 128;
pub const SCREEN_HEIGHT: usize = 64;

/// Control byte: the bytes after it are commands.
pub const CONTROL_COMMAND: u8 = 0x00;
/// Control byte: the bytes after it are display RAM data.
pub const CONTROL_DATA: u8 = 0x40;
/// Control byte flag (Co): it covers one byte only, then comes another control byte.
pub const CONTROL_CO: u8 = 0x80;
