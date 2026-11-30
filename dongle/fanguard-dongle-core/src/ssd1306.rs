//! Driver for the dongle's display: an SSD1306 OLED controller behind
//! [`I2cWrite`]. It sets the controller up, sends pictures to it and turns
//! the panel off; see `display.rs` for the wiring and the control bytes.
//!
//! No write is longer than a page of display RAM and its control byte (129
//! bytes), which the I2C driver on the board can take in one go, and none is
//! a control byte alone, which that driver would not send.

use crate::display::{I2cWrite, CONTROL_COMMAND, CONTROL_DATA, SCREEN_HEIGHT, SCREEN_WIDTH, SSD1306_ADDR};
use crate::frame::{Frame, PAGES};

/// Sets the controller up from whatever state it is in, with the panel off
/// (datasheet section 10; the values are those of the usual 128x64 and
/// 128x32 modules).
const INIT: [u8; 26] = [
    CONTROL_COMMAND,
    0xae, // display off
    0xd5, 0x80, // clock: default divider and frequency
    0xa8, (SCREEN_HEIGHT - 1) as u8, // multiplex ratio: one COM line a row
    0xd3, 0x00, // no display offset
    0x40, // start line 0
    0x8d, 0x14, // charge pump on: the panel's voltage is made from 3.3 V
    0x20, 0x00, // horizontal addressing: the pointer runs along a page
    0xa1, // segment remap: column 0 is on the left ...
    0xc8, // ... and COM scan remapped: page 0 is at the top
    0xda, if SCREEN_HEIGHT == 64 { 0x12 } else { 0x02 }, // COM pins, as the panel is wired
    0x81, CONTRAST,
    0xd9, 0xf1, // pre-charge, for the charge pump
    0xdb, 0x40, // VCOMH deselect level
    0xa4, // show the RAM
    0xa6, // not inverted
    0x2e, // no scrolling
];
/// Out of 255. Lower than the modules' usual 0xcf: the dongle sits close to
/// its user, and an OLED wears with brightness.
const CONTRAST: u8 = 0x8f;
const DISPLAY_OFF: u8 = 0xae;
const DISPLAY_ON: u8 = 0xaf;
const COLUMN_RANGE: u8 = 0x21;
const PAGE_RANGE: u8 = 0x22;

pub struct Display<I: I2cWrite> {
    bus: I,
    /// What the panel shows, once the controller is set up and on. `None`
    /// before the first picture, after `sleep`, and after an error.
    shown: Option<Frame>,
}

impl<I: I2cWrite> Display<I> {
    /// Sends nothing yet: the controller is set up with the first picture.
    pub fn new(bus: I) -> Self { Display { bus, shown: None } }

    pub fn bus(&self) -> &I { &self.bus }

    /// Shows `frame`. If the panel is on, only what differs from the picture
    /// it shows is sent. If not (at first, after `sleep`, after an error),
    /// the controller is set up again, takes the whole picture and is
    /// turned on: so a display that lost power in between comes back.
    ///
    /// A controller that resets without an I2C error, such as on a brownout,
    /// is not noticed here: it stays dark until the next `sleep` or error
    /// makes this set it up again.
    pub fn show(&mut self, frame: Frame) -> Result<(), I::Error> {
        let result = self.send(&frame);
        self.shown = result.is_ok().then_some(frame);
        result
    }

    /// Turns the panel off. It draws next to no current then, and does not
    /// wear.
    pub fn sleep(&mut self) -> Result<(), I::Error> {
        self.shown = None;
        self.bus.write(SSD1306_ADDR, &[CONTROL_COMMAND, DISPLAY_OFF])
    }

    fn send(&mut self, frame: &Frame) -> Result<(), I::Error> {
        let off = self.shown.is_none();
        if off {
            self.bus.write(SSD1306_ADDR, &INIT)?;
        }
        for page in 0..PAGES {
            let new = frame.page(page);
            // The columns of this page to send: from the first to the last
            // that differ, or all of them.
            let (first, last) = match &self.shown {
                None => (0, SCREEN_WIDTH - 1),
                Some(shown) => {
                    let old = shown.page(page);
                    let Some(first) = (0..SCREEN_WIDTH).find(|&x| new[x] != old[x]) else { continue };
                    (first, (first..SCREEN_WIDTH).rfind(|&x| new[x] != old[x]).unwrap_or(first))
                }
            };
            // The RAM pointer goes to the first of these columns, and stays
            // within them and this page.
            let window = [CONTROL_COMMAND, COLUMN_RANGE, first as u8, last as u8, PAGE_RANGE, page as u8, page as u8];
            self.bus.write(SSD1306_ADDR, &window)?;
            let mut data = [CONTROL_DATA; 1 + SCREEN_WIDTH];
            let columns = &new[first..=last];
            data[1..=columns.len()].copy_from_slice(columns);
            self.bus.write(SSD1306_ADDR, &data[..=columns.len()])?;
        }
        if off {
            self.bus.write(SSD1306_ADDR, &[CONTROL_COMMAND, DISPLAY_ON])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::ssd1306::{Nack, Ssd1306};

    /// The model of the controller behind a bus that counts what is sent,
    /// holds every write to what the board's I2C driver takes, and can stop
    /// answering.
    struct Bus {
        panel: Ssd1306,
        bytes: usize,
        dead: bool,
    }

    impl I2cWrite for Bus {
        type Error = Nack;

        fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), Nack> {
            if self.dead {
                return Err(Nack { addr });
            }
            assert!((2..=256).contains(&bytes.len()), "a write of {} bytes", bytes.len());
            self.bytes += bytes.len();
            self.panel.write(addr, bytes)
        }
    }

    fn display() -> Display<Bus> {
        Display::new(Bus { panel: Ssd1306::new(SCREEN_HEIGHT), bytes: 0, dead: false })
    }

    fn picture(text: &str) -> Frame {
        let mut frame = Frame::blank();
        frame.outline(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
        frame.text_centred(20, 2, text);
        frame
    }

    /// The panel is on and shows exactly `frame`, and the controller found
    /// nothing wrong with what it was sent.
    fn shows(d: &mut Display<Bus>, frame: &Frame) -> bool {
        assert_eq!(d.bus.panel.take_log(), [] as [&str; 0]);
        d.bus.panel.registers().display_on
            && (0..SCREEN_HEIGHT).all(|y| (0..SCREEN_WIDTH).all(|x| d.bus.panel.pixel(x, y) == frame.get(x, y)))
    }

    #[test]
    fn the_first_picture_sets_the_controller_up() {
        let mut d = display();
        let frame = picture("first");
        d.show(frame.clone()).unwrap();
        assert!(shows(&mut d, &frame));
        assert_eq!(d.bus.panel.registers().contrast, CONTRAST);
    }

    #[test]
    fn the_next_picture_sends_only_what_differs() {
        let mut d = display();
        let frame = picture("first");
        d.show(frame.clone()).unwrap();
        let whole = d.bus.bytes;

        // the same again: nothing to send
        d.show(frame.clone()).unwrap();
        assert_eq!(d.bus.bytes, whole);

        // a few pixels in one page
        let mut dotted = frame.clone();
        dotted.fill(100, 58, 4, 3);
        d.show(dotted.clone()).unwrap();
        assert!(d.bus.bytes - whole < 16, "{} bytes for a dot", d.bus.bytes - whole);
        assert!(shows(&mut d, &dotted));

        // another picture altogether, pixels that go dark included
        let other = picture("second");
        d.show(other.clone()).unwrap();
        assert!(shows(&mut d, &other));
    }

    #[test]
    fn sleep_turns_the_panel_off_and_the_next_picture_turns_it_on() {
        let mut d = display();
        d.show(picture("first")).unwrap();
        d.sleep().unwrap();
        assert!(!d.bus.panel.registers().display_on);

        // The display lost power meanwhile: it comes back set up and whole.
        d.bus.panel = Ssd1306::new(SCREEN_HEIGHT);
        let frame = picture("again");
        d.show(frame.clone()).unwrap();
        assert!(shows(&mut d, &frame));
    }

    #[test]
    fn a_display_that_stops_answering_is_set_up_again_when_it_is_back() {
        let mut d = display();
        d.show(picture("first")).unwrap();
        d.bus.dead = true;
        assert!(d.show(picture("lost")).is_err());

        d.bus.dead = false;
        d.bus.panel = Ssd1306::new(SCREEN_HEIGHT);
        let frame = picture("back");
        d.show(frame.clone()).unwrap();
        assert!(shows(&mut d, &frame));
    }
}
