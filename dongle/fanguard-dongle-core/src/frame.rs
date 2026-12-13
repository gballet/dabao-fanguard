//! The picture on the dongle's screen: one bit per pixel, laid out as the
//! SSD1306 keeps it, plus the little drawing the screens need (text in one
//! font, rectangles).

use crate::display::{SCREEN_HEIGHT, SCREEN_WIDTH};

/// The display RAM is made of pages: rows of bytes, each byte a column of 8
/// pixels with bit 0 at the top.
pub const PAGES: usize = SCREEN_HEIGHT / 8;

/// A character is 5 by 7 pixels in a cell of 6 by 8, times the scale.
pub const CHAR_WIDTH: usize = 6;
pub const CHAR_HEIGHT: usize = 8;
/// A ticker leaves this many character cells dark between the end of its
/// text and the start of the next round.
const TICKER_GAP: usize = 4;

#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    /// `ram[SCREEN_WIDTH * page + x]`; bit n is the pixel at row `8 * page + n`.
    ram: [u8; SCREEN_WIDTH * PAGES],
}

impl Frame {
    /// All pixels dark.
    pub fn blank() -> Self { Frame { ram: [0; SCREEN_WIDTH * PAGES] } }

    /// The bytes of one page, left to right.
    pub(crate) fn page(&self, page: usize) -> &[u8] { &self.ram[SCREEN_WIDTH * page..SCREEN_WIDTH * (page + 1)] }

    #[cfg(test)]
    pub(crate) fn get(&self, x: usize, y: usize) -> bool { self.ram[SCREEN_WIDTH * (y / 8) + x] >> (y % 8) & 1 == 1 }

    /// Lights a pixel; one that is off the screen is left out.
    pub fn set(&mut self, x: usize, y: usize) {
        if x < SCREEN_WIDTH && y < SCREEN_HEIGHT {
            self.ram[SCREEN_WIDTH * (y / 8) + x] |= 1 << (y % 8);
        }
    }

    /// Lights a rectangle.
    pub fn fill(&mut self, x: usize, y: usize, width: usize, height: usize) {
        for yy in y..y + height {
            for xx in x..x + width {
                self.set(xx, yy);
            }
        }
    }

    /// Turns the pixels of a rectangle that are on off, and the others on.
    /// What is outside the screen is left out.
    pub fn invert(&mut self, x: usize, y: usize, width: usize, height: usize) {
        for yy in y..(y + height).min(SCREEN_HEIGHT) {
            for xx in x..(x + width).min(SCREEN_WIDTH) {
                self.ram[yy / 8 * SCREEN_WIDTH + xx] ^= 1 << (yy % 8);
            }
        }
    }

    /// Lights the border, one pixel wide, of a rectangle.
    pub fn outline(&mut self, x: usize, y: usize, width: usize, height: usize) {
        if width == 0 || height == 0 {
            return;
        }
        self.fill(x, y, width, 1);
        self.fill(x, y + height - 1, width, 1);
        self.fill(x, y, 1, height);
        self.fill(x + width - 1, y, 1, height);
    }

    /// Writes `text` with its top left corner at (`x`, `y`), each font pixel
    /// `scale` pixels wide and high. What falls off the screen, on either
    /// side, is left out. Characters other than printable ASCII come out
    /// as '?'.
    pub fn text(&mut self, x: isize, y: usize, scale: usize, text: &str) {
        let cell = (CHAR_WIDTH * scale) as isize;
        for (i, c) in text.chars().enumerate() {
            let left = x + cell * i as isize;
            if left + cell <= 0 || left >= SCREEN_WIDTH as isize {
                continue;
            }
            let glyph = &FONT[match c {
                ' '..='~' => c as usize - ' ' as usize,
                _ => '?' as usize - ' ' as usize,
            }];
            for (column, bits) in glyph.iter().enumerate() {
                for row in (0..7).filter(|row| bits >> row & 1 == 1) {
                    for dx in 0..scale {
                        if let Ok(px) = usize::try_from(left + (column * scale + dx) as isize) {
                            self.fill(px, y + row * scale, 1, scale);
                        }
                    }
                }
            }
        }
    }

    /// Writes `text` in the middle of the screen's width, its top at `y`.
    pub fn text_centred(&mut self, y: usize, scale: usize, text: &str) {
        self.text((SCREEN_WIDTH.saturating_sub(text_width(scale, text)) / 2) as isize, y, scale, text);
    }

    /// Writes `text` as a ticker does, for a text wider than the screen: the
    /// text, a gap, the text again and so on, all of it `shift` pixels to
    /// the left. With `shift` going up, the text runs through from its
    /// start to its end, round after round.
    pub fn ticker(&mut self, y: usize, scale: usize, text: &str, shift: usize) {
        let round = ticker_round(scale, text);
        let x = -((shift % round) as isize);
        self.text(x, y, scale, text);
        self.text(x + round as isize, y, scale, text);
    }
}

/// By how many pixels a ticker moves until it shows the same again.
pub fn ticker_round(scale: usize, text: &str) -> usize {
    CHAR_WIDTH * (text.chars().count() + TICKER_GAP) * scale
}

/// How wide `text` comes out, without the gap after its last character.
pub fn text_width(scale: usize, text: &str) -> usize {
    (CHAR_WIDTH * text.chars().count()).saturating_sub(1) * scale
}

/// The classic 5x7 font of character displays, for ASCII 0x20 to 0x7e: five
/// columns a character, left to right, bit 0 at the top.
const FONT: [[u8; 5]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00], // space
    [0x00, 0x00, 0x5f, 0x00, 0x00], // !
    [0x00, 0x07, 0x00, 0x07, 0x00], // "
    [0x14, 0x7f, 0x14, 0x7f, 0x14], // #
    [0x24, 0x2a, 0x7f, 0x2a, 0x12], // $
    [0x23, 0x13, 0x08, 0x64, 0x62], // %
    [0x36, 0x49, 0x55, 0x22, 0x50], // &
    [0x00, 0x05, 0x03, 0x00, 0x00], // '
    [0x00, 0x1c, 0x22, 0x41, 0x00], // (
    [0x00, 0x41, 0x22, 0x1c, 0x00], // )
    [0x14, 0x08, 0x3e, 0x08, 0x14], // *
    [0x08, 0x08, 0x3e, 0x08, 0x08], // +
    [0x00, 0x50, 0x30, 0x00, 0x00], // ,
    [0x08, 0x08, 0x08, 0x08, 0x08], // -
    [0x00, 0x60, 0x60, 0x00, 0x00], // .
    [0x20, 0x10, 0x08, 0x04, 0x02], // /
    [0x3e, 0x51, 0x49, 0x45, 0x3e], // 0
    [0x00, 0x42, 0x7f, 0x40, 0x00], // 1
    [0x42, 0x61, 0x51, 0x49, 0x46], // 2
    [0x21, 0x41, 0x45, 0x4b, 0x31], // 3
    [0x18, 0x14, 0x12, 0x7f, 0x10], // 4
    [0x27, 0x45, 0x45, 0x45, 0x39], // 5
    [0x3c, 0x4a, 0x49, 0x49, 0x30], // 6
    [0x01, 0x71, 0x09, 0x05, 0x03], // 7
    [0x36, 0x49, 0x49, 0x49, 0x36], // 8
    [0x06, 0x49, 0x49, 0x29, 0x1e], // 9
    [0x00, 0x36, 0x36, 0x00, 0x00], // :
    [0x00, 0x56, 0x36, 0x00, 0x00], // ;
    [0x08, 0x14, 0x22, 0x41, 0x00], // <
    [0x14, 0x14, 0x14, 0x14, 0x14], // =
    [0x00, 0x41, 0x22, 0x14, 0x08], // >
    [0x02, 0x01, 0x51, 0x09, 0x06], // ?
    [0x32, 0x49, 0x79, 0x41, 0x3e], // @
    [0x7e, 0x11, 0x11, 0x11, 0x7e], // A
    [0x7f, 0x49, 0x49, 0x49, 0x36], // B
    [0x3e, 0x41, 0x41, 0x41, 0x22], // C
    [0x7f, 0x41, 0x41, 0x22, 0x1c], // D
    [0x7f, 0x49, 0x49, 0x49, 0x41], // E
    [0x7f, 0x09, 0x09, 0x09, 0x01], // F
    [0x3e, 0x41, 0x49, 0x49, 0x7a], // G
    [0x7f, 0x08, 0x08, 0x08, 0x7f], // H
    [0x00, 0x41, 0x7f, 0x41, 0x00], // I
    [0x20, 0x40, 0x41, 0x3f, 0x01], // J
    [0x7f, 0x08, 0x14, 0x22, 0x41], // K
    [0x7f, 0x40, 0x40, 0x40, 0x40], // L
    [0x7f, 0x02, 0x0c, 0x02, 0x7f], // M
    [0x7f, 0x04, 0x08, 0x10, 0x7f], // N
    [0x3e, 0x41, 0x41, 0x41, 0x3e], // O
    [0x7f, 0x09, 0x09, 0x09, 0x06], // P
    [0x3e, 0x41, 0x51, 0x21, 0x5e], // Q
    [0x7f, 0x09, 0x19, 0x29, 0x46], // R
    [0x46, 0x49, 0x49, 0x49, 0x31], // S
    [0x01, 0x01, 0x7f, 0x01, 0x01], // T
    [0x3f, 0x40, 0x40, 0x40, 0x3f], // U
    [0x1f, 0x20, 0x40, 0x20, 0x1f], // V
    [0x3f, 0x40, 0x38, 0x40, 0x3f], // W
    [0x63, 0x14, 0x08, 0x14, 0x63], // X
    [0x07, 0x08, 0x70, 0x08, 0x07], // Y
    [0x61, 0x51, 0x49, 0x45, 0x43], // Z
    [0x00, 0x7f, 0x41, 0x41, 0x00], // [
    [0x02, 0x04, 0x08, 0x10, 0x20], // backslash
    [0x00, 0x41, 0x41, 0x7f, 0x00], // ]
    [0x04, 0x02, 0x01, 0x02, 0x04], // ^
    [0x40, 0x40, 0x40, 0x40, 0x40], // _
    [0x00, 0x01, 0x02, 0x04, 0x00], // `
    [0x20, 0x54, 0x54, 0x54, 0x78], // a
    [0x7f, 0x48, 0x44, 0x44, 0x38], // b
    [0x38, 0x44, 0x44, 0x44, 0x20], // c
    [0x38, 0x44, 0x44, 0x48, 0x7f], // d
    [0x38, 0x54, 0x54, 0x54, 0x18], // e
    [0x08, 0x7e, 0x09, 0x01, 0x02], // f
    [0x0c, 0x52, 0x52, 0x52, 0x3e], // g
    [0x7f, 0x08, 0x04, 0x04, 0x78], // h
    [0x00, 0x44, 0x7d, 0x40, 0x00], // i
    [0x20, 0x40, 0x44, 0x3d, 0x00], // j
    [0x7f, 0x10, 0x28, 0x44, 0x00], // k
    [0x00, 0x41, 0x7f, 0x40, 0x00], // l
    [0x7c, 0x04, 0x18, 0x04, 0x78], // m
    [0x7c, 0x08, 0x04, 0x04, 0x78], // n
    [0x38, 0x44, 0x44, 0x44, 0x38], // o
    [0x7c, 0x14, 0x14, 0x14, 0x08], // p
    [0x08, 0x14, 0x14, 0x18, 0x7c], // q
    [0x7c, 0x08, 0x04, 0x04, 0x08], // r
    [0x48, 0x54, 0x54, 0x54, 0x20], // s
    [0x04, 0x3f, 0x44, 0x40, 0x20], // t
    [0x3c, 0x40, 0x40, 0x20, 0x7c], // u
    [0x1c, 0x20, 0x40, 0x20, 0x1c], // v
    [0x3c, 0x40, 0x30, 0x40, 0x3c], // w
    [0x44, 0x28, 0x10, 0x28, 0x44], // x
    [0x0c, 0x50, 0x50, 0x50, 0x3c], // y
    [0x44, 0x64, 0x54, 0x4c, 0x44], // z
    [0x00, 0x08, 0x36, 0x41, 0x00], // {
    [0x00, 0x00, 0x7f, 0x00, 0x00], // |
    [0x00, 0x41, 0x36, 0x08, 0x00], // }
    [0x08, 0x04, 0x08, 0x10, 0x08], // ~
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The pixels of one character cell: 6 columns from `x`, 8 rows from 16.
    fn cell(f: &Frame, x: usize) -> Vec<bool> {
        (16..16 + CHAR_HEIGHT).flat_map(|y| (x..x + CHAR_WIDTH).map(move |xx| f.get(xx, y))).collect()
    }

    /// The cell of a character written by itself.
    fn alone(c: &str) -> Vec<bool> {
        let mut f = Frame::blank();
        f.text(0, 16, 1, c);
        cell(&f, 0)
    }

    #[test]
    fn a_ticker_runs_through_the_text_and_starts_over_after_a_gap() {
        let text = "abcdefghijklmnopqrstuvwxyz"; // wider than the screen
        let at = |shift| {
            let mut f = Frame::blank();
            f.ticker(16, 1, text, shift);
            f
        };
        // at first the text starts at the left edge
        assert_eq!(cell(&at(0), 0), alone("a"));
        assert_eq!(cell(&at(0), 20 * CHAR_WIDTH), alone("u"));
        // ten characters on, the eleventh is there
        assert_eq!(cell(&at(10 * CHAR_WIDTH), 0), alone("k"));
        // half a character on, the first is cut at the edge and the second whole
        assert_eq!(cell(&at(3), 3), alone("b"));
        assert!(at(3) != at(0));
        // towards the end of the round, the text comes in again behind the gap
        let round = ticker_round(1, text);
        let f = at(round - 2 * CHAR_WIDTH);
        assert_eq!(cell(&f, 0), alone(" "));
        assert_eq!(cell(&f, 2 * CHAR_WIDTH), alone("a"));
        // and a round later all is as it was
        assert!(at(round + 3) == at(3));
    }
}
