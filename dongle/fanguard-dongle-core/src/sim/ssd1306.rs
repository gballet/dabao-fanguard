//! A model of the SSD1306 OLED controller as seen over I2C, for the simulator
//! and for testing screen code without a board. It follows the SSD1306
//! datasheet (Solomon Systech, rev 1.1) and its charge pump application note.
//!
//! What is modelled: the control byte with its Co bit; display RAM with page,
//! horizontal and vertical addressing and the column and page ranges;
//! display on/off, inverse, entire display on, contrast (stored only), the
//! charge pump; and how RAM reaches the panel (segment remap, COM scan
//! direction, start line, display offset, multiplex ratio). Timing commands
//! are accepted and ignored. Scrolling, fade and zoom are parsed and logged
//! as not modelled. Unknown commands are logged and skipped.
//!
//! Orientation: the picture is drawn the way the usual modules show it with
//! the usual init (segment remap 0xA1, COM scan remapped 0xC8): RAM column 0,
//! page 0, bit 0 is the top left pixel. Without 0xA1 the picture is mirrored
//! left to right, without 0xC8 top to bottom, as on such a module.
//!
//! At power-on the display RAM holds noise, as on the real chip, so screen
//! code that forgets to clear it shows that.

use std::fmt::Write as _;

use crate::display::{I2cWrite, CONTROL_CO, CONTROL_DATA, SCREEN_WIDTH, SSD1306_ADDR};

/// Display RAM: 128 columns by 8 pages of 8 rows, whatever the panel size.
pub const RAM_COLUMNS: usize = 128;
pub const RAM_PAGES: usize = 8;
pub const RAM_ROWS: usize = 8 * RAM_PAGES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    Horizontal,
    Vertical,
    Page,
}

/// The device did not acknowledge its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nack {
    pub addr: u8,
}

/// What the controller's commands set, as opposed to the picture: its
/// settings and its RAM write pointer. Read them through
/// [`Ssd1306::registers`]; only I2C writes change them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers {
    pub display_on: bool,
    pub inverse: bool,
    /// 0xA5: every pixel lit, whatever RAM holds.
    pub entire_on: bool,
    pub contrast: u8,
    pub charge_pump: bool,
    pub addressing: Addressing,
    /// RAM write pointer.
    pub column: u8,
    pub page: u8,
    pub column_range: (u8, u8),
    pub page_range: (u8, u8),
    pub segment_remap: bool,
    pub com_remap: bool,
    pub start_line: u8,
    pub display_offset: u8,
    /// Number of COM lines driven (the multiplex ratio), 16..=64.
    pub mux: u8,
    pub com_pins: u8,
}

pub struct Ssd1306 {
    addr: u8,
    height: usize,
    /// `ram[page][column]`; bit n of a byte is row `8 * page + n`.
    ram: [[u8; RAM_COLUMNS]; RAM_PAGES],
    regs: Registers,
    /// Bytes of a command whose arguments have not all arrived yet.
    pending: Vec<u8>,
    log: Vec<String>,
}

impl Ssd1306 {
    /// A controller at address 0x3C driving a panel `SCREEN_WIDTH` wide and
    /// `height` (32 or 64) high, in its reset state.
    pub fn new(height: usize) -> Self {
        assert!(height % 8 == 0 && (16..=RAM_ROWS).contains(&height), "panel height {height}");
        let mut ram = [[0u8; RAM_COLUMNS]; RAM_PAGES];
        let mut x: u32 = 0x2545_f491;
        for b in ram.iter_mut().flatten() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        Ssd1306 {
            addr: SSD1306_ADDR,
            height,
            ram,
            // reset values, datasheet section 10
            regs: Registers {
                display_on: false,
                inverse: false,
                entire_on: false,
                contrast: 0x7f,
                charge_pump: false,
                addressing: Addressing::Page,
                column: 0,
                page: 0,
                column_range: (0, RAM_COLUMNS as u8 - 1),
                page_range: (0, RAM_PAGES as u8 - 1),
                segment_remap: false,
                com_remap: false,
                start_line: 0,
                display_offset: 0,
                mux: RAM_ROWS as u8,
                com_pins: 0x12,
            },
            pending: Vec::new(),
            log: Vec::new(),
        }
    }

    pub fn width(&self) -> usize { SCREEN_WIDTH }
    pub fn height(&self) -> usize { self.height }
    pub fn ram(&self) -> &[[u8; RAM_COLUMNS]; RAM_PAGES] { &self.ram }
    pub fn registers(&self) -> &Registers { &self.regs }

    /// Messages about commands that are unknown, not modelled or likely
    /// mistakes, since the last call.
    pub fn take_log(&mut self) -> Vec<String> { core::mem::take(&mut self.log) }

    /// Is the panel pixel at `x` (from the left) and `y` (from the top) lit?
    pub fn pixel(&self, x: usize, y: usize) -> bool {
        assert!(x < SCREEN_WIDTH && y < self.height);
        let r = &self.regs;
        if !r.display_on || !r.charge_pump {
            return false;
        }
        if r.entire_on {
            return true;
        }
        let column = if r.segment_remap { x } else { RAM_COLUMNS - 1 - x };
        // The panel's rows are wired to the COM lines bottom up (see the
        // orientation note at the top). With an offset, what COM c + offset
        // would show moves to COM c (datasheet 10.1.15).
        let com = (self.height - 1 - y + r.display_offset as usize) % RAM_ROWS;
        let mux = r.mux as usize;
        let scan = if r.com_remap { (mux - 1).checked_sub(com) } else { Some(com) };
        let Some(scan) = scan.filter(|&s| s < mux) else { return false };
        let row = (scan + r.start_line as usize) % RAM_ROWS;
        let lit = (self.ram[row / 8][column] >> (row % 8)) & 1 == 1;
        lit != r.inverse
    }

    /// One line saying what the controller is doing besides the picture.
    pub fn status(&self) -> String {
        let r = &self.regs;
        let mut s = format!("ssd1306 {}x{}: ", SCREEN_WIDTH, self.height);
        match (r.display_on, r.charge_pump) {
            (false, _) => s.push_str("display off"),
            (true, false) => s.push_str("display on, charge pump off (dark)"),
            (true, true) => s.push_str("display on"),
        }
        if r.inverse {
            s.push_str(", inverse");
        }
        if r.entire_on {
            s.push_str(", entire display on");
        }
        let _ = write!(s, ", contrast 0x{:02x}", r.contrast);
        s
    }

    /// The panel as text, two pixel rows per line, in a frame, with the
    /// status line under it.
    pub fn render_text(&self) -> String {
        let mut s = String::new();
        let bar = "─".repeat(SCREEN_WIDTH);
        let _ = writeln!(s, "┌{bar}┐");
        for y in (0..self.height).step_by(2) {
            s.push('│');
            for x in 0..SCREEN_WIDTH {
                s.push(match (self.pixel(x, y), self.pixel(x, y + 1)) {
                    (false, false) => ' ',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (true, true) => '█',
                });
            }
            s.push_str("│\n");
        }
        let _ = writeln!(s, "└{bar}┘");
        let _ = writeln!(s, "{}", self.status());
        s
    }

    /// The panel as a plain PBM image, lit pixels white on black like the OLED
    /// (in PBM, 1 is black).
    pub fn render_pbm(&self) -> String {
        let mut s = format!("P1\n# {}\n{} {}\n", self.status(), SCREEN_WIDTH, self.height);
        for y in 0..self.height {
            // PBM lines should stay under 70 characters: half a row per line
            for half in 0..2 {
                for x in half * SCREEN_WIDTH / 2..(half + 1) * SCREEN_WIDTH / 2 {
                    s.push(if self.pixel(x, y) { '0' } else { '1' });
                }
                s.push('\n');
            }
        }
        s
    }

    fn note(&mut self, msg: String) { self.log.push(msg); }

    fn data(&mut self, b: u8) {
        if let Some(&c) = self.pending.first() {
            self.note(format!("command 0x{c:02x} lacks its arguments; dropped"));
            self.pending.clear();
        }
        let r = &mut self.regs;
        self.ram[r.page as usize][r.column as usize] = b;
        let (c0, c1) = r.column_range;
        let (p0, p1) = r.page_range;
        // datasheet 10.1.3 to 10.1.5
        match r.addressing {
            Addressing::Page => r.column = if r.column >= c1 { c0 } else { r.column + 1 },
            Addressing::Horizontal => {
                if r.column >= c1 {
                    r.column = c0;
                    r.page = if r.page >= p1 { p0 } else { r.page + 1 };
                } else {
                    r.column += 1;
                }
            }
            Addressing::Vertical => {
                if r.page >= p1 {
                    r.page = p0;
                    r.column = if r.column >= c1 { c0 } else { r.column + 1 };
                } else {
                    r.page += 1;
                }
            }
        }
    }

    fn command_byte(&mut self, b: u8) {
        self.pending.push(b);
        let needed = match self.pending[0] {
            0x20 | 0x23 | 0x81 | 0x8d | 0xa8 | 0xd3 | 0xd5 | 0xd6 | 0xd9 | 0xda | 0xdb => 2,
            0x21 | 0x22 | 0xa3 => 3,
            0x29 | 0x2a => 6,
            0x26 | 0x27 => 7,
            _ => 1,
        };
        if self.pending.len() == needed {
            let cmd = core::mem::take(&mut self.pending);
            self.command(&cmd);
        }
    }

    /// Runs one complete command (datasheet section 9 and 10).
    fn command(&mut self, cmd: &[u8]) {
        let was_visible = self.regs.display_on && self.regs.charge_pump;
        match *cmd {
            // fundamental
            [0x81, contrast] => self.regs.contrast = contrast,
            [0xa4] => self.regs.entire_on = false,
            [0xa5] => self.regs.entire_on = true,
            [0xa6] => self.regs.inverse = false,
            [0xa7] => self.regs.inverse = true,
            [0xae] => self.regs.display_on = false,
            [0xaf] => self.regs.display_on = true,
            [0x8d, a] => self.regs.charge_pump = a & 0x04 != 0,
            // addressing
            [c @ 0x00..=0x0f] => self.page_mode_only(c, |r| r.column = r.column & 0xf0 | c),
            [c @ 0x10..=0x1f] => self.page_mode_only(c, |r| r.column = (c & 0x07) << 4 | r.column & 0x0f),
            [c @ 0xb0..=0xb7] => self.page_mode_only(c, |r| r.page = c & 0x07),
            [0x20, mode] => match mode & 0x03 {
                0 => self.regs.addressing = Addressing::Horizontal,
                1 => self.regs.addressing = Addressing::Vertical,
                2 => self.regs.addressing = Addressing::Page,
                _ => self.note(format!("0x20 0x{mode:02x}: invalid addressing mode, ignored")),
            },
            [0x21, a, b] => {
                self.regs.column_range = (a & 0x7f, b & 0x7f);
                self.regs.column = a & 0x7f;
            }
            [0x22, a, b] => {
                self.regs.page_range = (a & 0x07, b & 0x07);
                self.regs.page = a & 0x07;
            }
            // hardware configuration
            [c @ 0x40..=0x7f] => self.regs.start_line = c & 0x3f,
            [0xa0] => self.regs.segment_remap = false,
            [0xa1] => self.regs.segment_remap = true,
            [0xa8, a] => {
                if (a & 0x3f) < 15 {
                    self.note(format!("0xa8 0x{a:02x}: multiplex ratio below 16, ignored"));
                } else {
                    self.regs.mux = (a & 0x3f) + 1;
                }
            }
            [0xc0] => self.regs.com_remap = false,
            [0xc8] => self.regs.com_remap = true,
            [0xd3, a] => self.regs.display_offset = a & 0x3f,
            [0xda, a] => {
                self.regs.com_pins = a & 0x32;
                // The panel's wiring decides which value is right; the
                // usual modules need these.
                let want = if self.height == 64 { 0x12 } else { 0x02 };
                if self.regs.com_pins != want {
                    self.note(format!(
                        "0xda 0x{a:02x}: COM pins configuration; a 128x{} panel usually needs 0x{want:02x}, \
                         else rows come out interleaved (not modelled)",
                        self.height
                    ));
                }
            }
            // timing and driving: no effect on the picture
            [0xd5, _] | [0xd9, _] | [0xdb, _] | [0xe3] => {}
            // scrolling, fade, zoom
            [0x26 | 0x27 | 0x29 | 0x2a | 0x2f | 0xa3, ..] | [0x23 | 0xd6, _] => {
                self.note(format!("command 0x{:02x}: not modelled, ignored", cmd[0]))
            }
            [0x2e] => {}
            _ => self.note(format!("unknown command 0x{:02x}, ignored", cmd[0])),
        }
        if self.regs.display_on && !self.regs.charge_pump && (was_visible || cmd[0] == 0xaf) {
            self.note("display on while the charge pump is off: the panel stays dark (0x8d 0x14 turns it on)".into());
        }
    }

    fn page_mode_only(&mut self, c: u8, set: impl FnOnce(&mut Registers)) {
        let mode = self.regs.addressing;
        if mode != Addressing::Page {
            self.note(format!("command 0x{c:02x} is for page addressing mode, but the mode is {mode:?}"));
        }
        set(&mut self.regs);
    }
}

impl I2cWrite for Ssd1306 {
    type Error = Nack;

    fn write(&mut self, addr: u8, bytes: &[u8]) -> Result<(), Nack> {
        if addr != self.addr {
            if addr >> 1 == self.addr {
                self.note(format!("write to 0x{addr:02x}: that is the address shifted left; use 0x{:02x}", self.addr));
            }
            return Err(Nack { addr });
        }
        let mut rest = bytes;
        while let Some((&control, after)) = rest.split_first() {
            if control & !(CONTROL_CO | CONTROL_DATA) != 0 {
                self.note(format!("control byte 0x{control:02x}: its low six bits should be 0"));
            }
            let data = control & CONTROL_DATA != 0;
            let (now, next) = if control & CONTROL_CO != 0 {
                after.split_at(after.len().min(1))
            } else {
                (after, &[][..])
            };
            for &b in now {
                if data {
                    self.data(b);
                } else {
                    self.command_byte(b);
                }
            }
            rest = next;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::{CONTROL_COMMAND, SCREEN_HEIGHT};

    /// The init sequence of the common drivers (Adafruit, u8g2) for 128x64.
    const INIT_128X64: &[u8] = &[
        0xae, 0xd5, 0x80, 0xa8, 0x3f, 0xd3, 0x00, 0x40, 0x8d, 0x14, 0x20, 0x00, 0xa1, 0xc8, 0xda, 0x12, 0x81,
        0xcf, 0xd9, 0xf1, 0xdb, 0x40, 0xa4, 0xa6, 0x2e, 0xaf,
    ];
    const INIT_128X32: &[u8] = &[
        0xae, 0xd5, 0x80, 0xa8, 0x1f, 0xd3, 0x00, 0x40, 0x8d, 0x14, 0x20, 0x00, 0xa1, 0xc8, 0xda, 0x02, 0x81,
        0x8f, 0xd9, 0xf1, 0xdb, 0x40, 0xa4, 0xa6, 0x2e, 0xaf,
    ];

    /// The test pattern: 8x8 squares, lit where the square's row and column
    /// add up to an even number.
    fn pattern(x: usize, y: usize) -> bool { (x / 8 + y / 8) % 2 == 0 }

    fn pattern_bytes(height: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for page in 0..height / 8 {
            for x in 0..SCREEN_WIDTH {
                out.push((0..8).fold(0, |b, bit| b | (pattern(x, 8 * page + bit) as u8) << bit));
            }
        }
        out
    }

    fn commands(d: &mut Ssd1306, cmds: &[u8]) {
        let mut w = vec![CONTROL_COMMAND];
        w.extend_from_slice(cmds);
        d.write(SSD1306_ADDR, &w).unwrap();
    }

    /// Sends the frame in 16-byte writes, as drivers with small buffers do.
    fn frame(d: &mut Ssd1306, pages: u8) {
        commands(d, &[0x21, 0, 127, 0x22, 0, 0xff]);
        for chunk in pattern_bytes(8 * pages as usize).chunks(16) {
            let mut w = vec![CONTROL_DATA];
            w.extend_from_slice(chunk);
            d.write(SSD1306_ADDR, &w).unwrap();
        }
    }

    fn shows_pattern(d: &Ssd1306) -> bool {
        (0..d.height()).all(|y| (0..SCREEN_WIDTH).all(|x| d.pixel(x, y) == pattern(x, y)))
    }

    #[test]
    fn init_and_frame_128x64() {
        let mut d = Ssd1306::new(64);
        assert_eq!(d.status(), "ssd1306 128x64: display off, contrast 0x7f");
        commands(&mut d, INIT_128X64);
        frame(&mut d, 8);
        assert!(d.take_log().is_empty());
        assert_eq!(d.ram()[0][0], 0xff);
        assert_eq!(d.ram()[0][1], 0xff);
        assert_eq!(d.ram()[0][8], 0x00);
        assert_eq!(d.ram()[1][0], 0x00);
        assert_eq!(d.ram()[0][9], 0x00);
        assert!(shows_pattern(&d));

        let text = d.render_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 64 / 2 + 3);
        assert_eq!(lines[0], format!("┌{}┐", "─".repeat(128)));
        let squares = format!("│{}│", "████████        ".repeat(8));
        let squares_shifted = format!("│{}│", "        ████████".repeat(8));
        assert_eq!(lines[1], squares);
        assert_eq!(lines[4], squares);
        assert_eq!(lines[5], squares_shifted);
        assert_eq!(lines[32], squares_shifted);
        assert_eq!(lines[33], format!("└{}┘", "─".repeat(128)));
        assert_eq!(lines[34], "ssd1306 128x64: display on, contrast 0xcf");
        assert!(text.ends_with('\n'));

        let pbm = d.render_pbm();
        let mut pbm_lines = pbm.lines();
        assert_eq!(pbm_lines.next(), Some("P1"));
        assert_eq!(pbm_lines.next(), Some("# ssd1306 128x64: display on, contrast 0xcf"));
        assert_eq!(pbm_lines.next(), Some("128 64"));
        let first = "0000000011111111".repeat(4);
        assert_eq!(pbm_lines.next(), Some(first.as_str()));
        assert_eq!(pbm_lines.count(), 2 * 64 - 1);
    }

    #[test]
    fn one_more_byte_changes_one_column() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, INIT_128X64);
        frame(&mut d, 8);
        commands(&mut d, &[0x21, 9, 9, 0x22, 0, 0]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 0x02]).unwrap();
        assert!(d.pixel(9, 1) && !d.pixel(9, 0));
        let text = d.render_text();
        assert!(text.lines().nth(1).unwrap().starts_with("│████████ ▄      ████████"));
    }

    #[test]
    fn init_and_frame_128x32() {
        let mut d = Ssd1306::new(32);
        commands(&mut d, INIT_128X32);
        frame(&mut d, 4);
        assert!(d.take_log().is_empty());
        assert!(shows_pattern(&d));
        assert_eq!(d.render_text().lines().count(), 32 / 2 + 3);
        assert_eq!(d.render_pbm().lines().nth(2), Some("128 32"));
    }

    #[test]
    fn page_addressing() {
        // as u8g2 sends a frame: per page, the page, the column, then 128 bytes
        let mut d = Ssd1306::new(64);
        commands(&mut d, INIT_128X64);
        commands(&mut d, &[0x20, 0x02]);
        let bytes = pattern_bytes(64);
        for (page, row) in bytes.chunks(128).enumerate() {
            commands(&mut d, &[0xb0 | page as u8, 0x00, 0x10]);
            let mut w = vec![CONTROL_DATA];
            w.extend_from_slice(row);
            d.write(SSD1306_ADDR, &w).unwrap();
            // the column wraps, the page stays
            assert_eq!((d.registers().page, d.registers().column), (page as u8, 0));
        }
        assert!(d.take_log().is_empty());
        assert!(shows_pattern(&d));

        // column from its two halves: 0x05 low, 0x12 high -> 0x25
        commands(&mut d, &[0xb3, 0x05, 0x12]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 0xaa]).unwrap();
        assert_eq!(d.ram()[3][0x25], 0xaa);
    }

    #[test]
    fn ranges_in_horizontal_and_vertical_addressing() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, &[0x20, 0x00, 0x21, 10, 13, 0x22, 2, 3]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(d.ram()[2][10..14], [1, 2, 3, 4]);
        assert_eq!(d.ram()[3][10..14], [5, 6, 7, 8]);
        // after the end of the range, back to its start
        assert_eq!((d.registers().page, d.registers().column), (2, 10));
        let before = (d.ram()[2][9], d.ram()[2][14], d.ram()[4][10]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 9]).unwrap();
        assert_eq!(d.ram()[2][10], 9);
        assert_eq!((d.ram()[2][9], d.ram()[2][14], d.ram()[4][10]), before);

        let mut d = Ssd1306::new(64);
        commands(&mut d, &[0x20, 0x01, 0x21, 10, 12, 0x22, 2, 3]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!([d.ram()[2][10], d.ram()[3][10]], [1, 2]);
        assert_eq!([d.ram()[2][11], d.ram()[3][11]], [3, 4]);
        assert_eq!([d.ram()[2][12], d.ram()[3][12]], [5, 6]);
        assert_eq!((d.registers().page, d.registers().column), (2, 10));
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 7]).unwrap();
        assert_eq!(d.ram()[2][10], 7);
    }

    #[test]
    fn co_bit_switches_between_commands_and_data() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, &[0x8d, 0x14, 0x20, 0x00]);
        // one command, one data byte, one command, then commands to the end
        d.write(SSD1306_ADDR, &[0x80, 0xaf, 0xc0, 0x5a, 0x80, 0xa7, 0x00, 0x81, 0x10]).unwrap();
        assert!(d.registers().display_on && d.registers().inverse);
        assert_eq!(d.registers().contrast, 0x10);
        assert_eq!(d.ram()[0][0], 0x5a);
        assert_eq!(d.registers().column, 1);
        // Co=0 data: everything after the control byte is data, even 0x80
        d.write(SSD1306_ADDR, &[0x40, 0x80, 0xaf]).unwrap();
        assert_eq!(d.ram()[0][1..3], [0x80, 0xaf]);
        assert!(d.take_log().is_empty());
    }

    #[test]
    fn a_command_split_over_writes() {
        // as Adafruit_SSD1306 sends commands: one byte per write
        let mut d = Ssd1306::new(64);
        for &b in &[0x21, 5, 6, 0x22, 1, 1] {
            d.write(SSD1306_ADDR, &[CONTROL_COMMAND, b]).unwrap();
        }
        assert_eq!((d.registers().column_range, d.registers().page_range), ((5, 6), (1, 1)));
        assert!(d.take_log().is_empty());

        // a data byte in the middle of a command drops the command
        d.write(SSD1306_ADDR, &[CONTROL_COMMAND, 0x81]).unwrap();
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 0x33]).unwrap();
        assert_eq!(d.registers().contrast, 0x7f);
        assert_eq!(d.ram()[1][5], 0x33);
        assert_eq!(d.take_log(), ["command 0x81 lacks its arguments; dropped"]);
    }

    #[test]
    fn unknown_and_unmodelled_commands_are_logged_and_skipped() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, &[0xad, 0x26, 0x00, 0x00, 0x00, 0x07, 0x00, 0xff, 0x2f, 0x8d, 0x14, 0xaf]);
        assert_eq!(
            d.take_log(),
            [
                "unknown command 0xad, ignored",
                "command 0x26: not modelled, ignored",
                "command 0x2f: not modelled, ignored",
            ]
        );
        // the scroll setup's six arguments were not taken for commands
        assert!(d.registers().display_on && d.registers().charge_pump);
        assert_eq!(d.registers().page, 0);
    }

    #[test]
    fn only_address_0x3c_answers() {
        let mut d = Ssd1306::new(SCREEN_HEIGHT);
        assert_eq!(d.write(0x3d, &[0x00, 0xaf]), Err(Nack { addr: 0x3d }));
        assert!(d.take_log().is_empty());
        assert_eq!(d.write(0x78, &[0x00, 0xaf]), Err(Nack { addr: 0x78 }));
        assert_eq!(d.take_log(), ["write to 0x78: that is the address shifted left; use 0x3c"]);
        assert!(!d.registers().display_on);
        assert_eq!(d.write(0x3c, &[]), Ok(()));
    }

    #[test]
    fn off_dark_inverse_and_entire_on() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, INIT_128X64);
        frame(&mut d, 8);
        commands(&mut d, &[0xae]);
        assert!(!d.pixel(0, 0));
        assert!(d.render_text().lines().nth(1).unwrap().chars().all(|c| c == ' ' || c == '│'));
        commands(&mut d, &[0xaf, 0xa7]);
        assert!(!d.pixel(0, 0) && d.pixel(8, 0) && !d.pixel(1, 0));
        assert_eq!(d.status(), "ssd1306 128x64: display on, inverse, contrast 0xcf");
        commands(&mut d, &[0xa5]);
        assert!(d.pixel(0, 0) && d.pixel(8, 0));
        commands(&mut d, &[0xa4, 0xa6]);
        assert!(shows_pattern(&d));

        // without the charge pump the panel stays dark
        let mut d = Ssd1306::new(64);
        commands(&mut d, &[0xaf]);
        assert!(!d.pixel(0, 0));
        assert_eq!(d.status(), "ssd1306 128x64: display on, charge pump off (dark), contrast 0x7f");
        assert_eq!(d.take_log().len(), 1);
    }

    #[test]
    fn orientation_follows_remap_and_scan_direction() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, INIT_128X64);
        commands(&mut d, &[0x21, 0, 127, 0x22, 0, 7]);
        let mut w = vec![CONTROL_DATA];
        w.extend(std::iter::repeat(0).take(1024));
        d.write(SSD1306_ADDR, &w).unwrap();
        commands(&mut d, &[0x21, 0, 0, 0x22, 0, 0]);
        d.write(SSD1306_ADDR, &[CONTROL_DATA, 0x01]).unwrap();
        let lit = |d: &Ssd1306| -> Vec<(usize, usize)> {
            (0..64).flat_map(|y| (0..128).map(move |x| (x, y))).filter(|&(x, y)| d.pixel(x, y)).collect()
        };
        assert_eq!(lit(&d), [(0, 0)]);
        commands(&mut d, &[0xa0]);
        assert_eq!(lit(&d), [(127, 0)]);
        commands(&mut d, &[0xc0]);
        assert_eq!(lit(&d), [(127, 63)]);
        commands(&mut d, &[0xa1, 0xc8]);
        // start line 1: RAM row 1 is at the top, so row 0 goes to the bottom
        commands(&mut d, &[0x41]);
        assert_eq!(lit(&d), [(0, 63)]);
        // offset 1: what COM 1 showed moves to COM 0 (datasheet 10.1.15),
        // and COM 0 is at the bottom
        commands(&mut d, &[0x40, 0xd3, 0x01]);
        assert_eq!(lit(&d), [(0, 1)]);
        // 32 COM lines driven, scanned from COM 31 down: the picture is in
        // the bottom half, the top half stays dark
        commands(&mut d, &[0xd3, 0x00, 0xa8, 0x1f]);
        assert_eq!(lit(&d), [(0, 32)]);
    }

    #[test]
    fn ram_holds_noise_at_power_on() {
        let mut d = Ssd1306::new(64);
        commands(&mut d, INIT_128X64);
        let lit = (0..64).flat_map(|y| (0..128).map(move |x| (x, y))).filter(|&(x, y)| d.pixel(x, y)).count();
        assert!(lit > 1000 && lit < 7000, "{lit}");
    }
}
