//! The face check: is the face in a picture the one that was enrolled?
//!
//! The host's camera takes the picture; the host finds the face in it and
//! sends it as `SIDE` x `SIDE` pixels of grey (src/facecrop.c). Here a small
//! convolutional network, built into the firmware (`face/model.bin`), turns
//! the picture into an [`Embedding`]: `EMBEDDING_LEN` numbers that point the
//! same way for two pictures of one person. The face that was enrolled is
//! kept as such numbers too, the template, and a picture shows that face if
//! the cosine between its numbers and the template is at least the model's
//! threshold.
//!
//! The network runs in integers alone, as the chip has no floating point:
//! 8-bit weights and activations, 32-bit sums, and after each layer a
//! multiplication and a shift that bring the sums back to 8 bits. It is
//! trained, measured and written out by dongle/face-model, whose export.py
//! computes the same integers: the pictures in `face/` and their embeddings
//! in `face/answers.bin` are its known answers.
//!
//! Layout of `face/model.bin`, little-endian:
//!
//! ```text
//! "FGFACE1\0"
//! u16 side of the picture    u16 length of the embedding
//! u16 number of layers       u16 threshold: cosine, in thousandths
//! then for each layer:
//!   u8 kind (0: every output channel from every input channel;
//!            1: depthwise, each channel from itself)
//!   u8 kernel size   u8 stride   u8 padding
//!   u16 input channels   u16 output channels
//!   u8 zero of the input   u8 zero of the output   u16 0
//!   i32 bias, i32 multiplier (each per output channel)
//!   u8 shift per output channel, then zeros up to a multiple of 4 bytes
//!   i8 weights, then zeros up to a multiple of 4 bytes; in the order
//!     [output channel][row][column][input channel], or for a depthwise
//!     layer [row][column][channel]
//! ```
//!
//! An activation `a` stands for the number `scale * (a - zero)`: zero is 0
//! after a ReLU, where nothing is negative, and 128 where a layer's output
//! has both signs (and for the picture itself). What lies outside the picture
//! counts as zero. The biases already hold what the input's zero takes off.
//! A layer's output is `clamp(((sum * multiplier) >> shift) + zero, 0, 255)`,
//! the shift rounding to nearest.

use std::sync::LazyLock;

/// The side of a picture, in pixels; must match the daemon (`FG_FACE_SIDE`).
pub const SIDE: usize = 64;
pub const PICTURE_LEN: usize = SIDE * SIDE;
pub const EMBEDDING_LEN: usize = 128;
/// A face: 8-bit grey, row by row.
pub type Picture = [u8; PICTURE_LEN];
pub type Embedding = [i8; EMBEDDING_LEN];

static MODEL: &[u8] = include_bytes!("face/model.bin");
const MAGIC: &[u8; 8] = b"FGFACE1\0";

struct Layer {
    depthwise: bool,
    kernel: usize,
    stride: usize,
    pad: usize,
    cin: usize,
    cout: usize,
    zero_in: u8,
    zero_out: i64,
    bias: Vec<i32>,
    multiplier: Vec<i32>,
    shift: &'static [u8],
    weights: &'static [u8],
}

struct Model {
    layers: Vec<Layer>,
    /// The least cosine, in thousandths, at which two faces are one.
    threshold: i32,
}

/// Reads `MODEL` front to back.
struct Reader(&'static [u8]);

impl Reader {
    fn bytes(&mut self, n: usize) -> &'static [u8] {
        assert!(n <= self.0.len(), "the face model ends early");
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }

    fn u8(&mut self) -> u8 { self.bytes(1)[0] }

    fn u16(&mut self) -> usize { u16::from_le_bytes(self.bytes(2).try_into().unwrap()) as usize }

    fn i32s(&mut self, n: usize) -> Vec<i32> {
        self.bytes(4 * n).chunks_exact(4).map(|b| i32::from_le_bytes(b.try_into().unwrap())).collect()
    }

    /// `n` bytes, and the zeros after them up to a multiple of 4.
    fn padded(&mut self, n: usize) -> &'static [u8] {
        let bytes = self.bytes(n);
        self.bytes(n.next_multiple_of(4) - n);
        bytes
    }
}

impl Model {
    /// The model built into the firmware. It is checked here once, so that
    /// `embed` cannot meet a layer that does not fit the one before it.
    fn parse() -> Model {
        let mut r = Reader(MODEL);
        assert!(r.bytes(8) == MAGIC, "not a face model");
        assert!(r.u16() == SIDE && r.u16() == EMBEDDING_LEN, "a face model for other sizes");
        let (count, threshold) = (r.u16(), r.u16() as i32);
        let (mut side, mut channels, mut zero) = (SIDE, 1, 128);
        let mut layers = Vec::with_capacity(count);
        for _ in 0..count {
            let (depthwise, kernel, stride, pad) = (r.u8() == 1, r.u8() as usize, r.u8() as usize, r.u8() as usize);
            let (cin, cout, zero_in, zero_out) = (r.u16(), r.u16(), r.u8(), r.u8());
            assert!(r.u16() == 0 && kernel >= 1 && stride >= 1 && cout >= 1);
            assert!(cin == channels && zero_in == zero && side + 2 * pad >= kernel, "a layer does not fit the one before");
            assert!(!depthwise || cin == cout);
            let (bias, multiplier, shift) = (r.i32s(cout), r.i32s(cout), r.padded(cout));
            assert!(shift.iter().all(|s| (1..=62).contains(s)));
            let weights = r.padded(kernel * kernel * if depthwise { cout } else { cout * cin });
            side = (side + 2 * pad - kernel) / stride + 1;
            (channels, zero) = (cout, zero_out);
            layers.push(Layer {
                depthwise,
                kernel,
                stride,
                pad,
                cin,
                cout,
                zero_in,
                zero_out: zero_out.into(),
                bias,
                multiplier,
                shift,
                weights,
            });
        }
        assert!(r.0.is_empty() && side == 1 && channels == EMBEDDING_LEN && zero == 128, "not a model of an embedding");
        Model { layers, threshold }
    }
}

/// Parsed when it is first used.
static PARSED: LazyLock<Model> = LazyLock::new(Model::parse);

/// The sum of each weight times its activation.
fn dot(weights: &[u8], activations: &[u8]) -> i32 {
    weights.iter().zip(activations).map(|(&w, &a)| (w as i8) as i32 * a as i32).sum()
}

impl Layer {
    /// Brings the sum of output channel `c` back to an activation.
    fn activation(&self, c: usize, sum: i32) -> u8 {
        let shift = self.shift[c];
        let scaled = (sum as i64 * self.multiplier[c] as i64 + (1i64 << (shift - 1))) >> shift;
        (scaled + self.zero_out).clamp(0, 255) as u8
    }

    /// Runs the layer on `input`, `side` pixels a side with the channels of
    /// each pixel together. Returns its output, laid out likewise, and that
    /// output's side.
    fn run(&self, input: &[u8], side: usize) -> (Vec<u8>, usize) {
        let (k, cin, cout) = (self.kernel, self.cin, self.cout);
        let out_side = (side + 2 * self.pad - k) / self.stride + 1;
        let mut out = vec![0u8; out_side * out_side * cout];
        // What lies outside the picture: the input's zero, in every channel.
        let outside = vec![self.zero_in; cin];
        let mut sums = vec![0i32; cout];
        for oy in 0..out_side {
            for ox in 0..out_side {
                sums.copy_from_slice(&self.bias);
                for ky in 0..k {
                    for kx in 0..k {
                        let (y, x) = ((oy * self.stride + ky).wrapping_sub(self.pad), (ox * self.stride + kx).wrapping_sub(self.pad));
                        let pixel = if y < side && x < side { &input[(y * side + x) * cin..][..cin] } else { &outside[..] };
                        if self.depthwise {
                            let weights = &self.weights[(ky * k + kx) * cin..][..cin];
                            for ((sum, &w), &a) in sums.iter_mut().zip(weights).zip(pixel) {
                                *sum += (w as i8) as i32 * a as i32;
                            }
                        } else {
                            for (c, sum) in sums.iter_mut().enumerate() {
                                *sum += dot(&self.weights[((c * k + ky) * k + kx) * cin..][..cin], pixel);
                            }
                        }
                    }
                }
                let at = (oy * out_side + ox) * cout;
                for (c, &sum) in sums.iter().enumerate() {
                    out[at + c] = self.activation(c, sum);
                }
            }
        }
        (out, out_side)
    }
}

/// The numbers that stand for the face in `picture`. This is the dongle's
/// long computation: millions of multiplications.
pub fn embed(picture: &Picture) -> Embedding {
    let (mut activations, mut side) = (picture.to_vec(), SIDE);
    for layer in &PARSED.layers {
        (activations, side) = layer.run(&activations, side);
    }
    // `Model::parse` checked that this is one pixel of EMBEDDING_LEN
    // channels, with zero at 128.
    core::array::from_fn(|i| (activations[i] as i32 - 128) as i8)
}

/// The cosine of the angle between two embeddings, in thousandths: 1000 if
/// they point the same way, 0 if one of them is all zeros.
pub fn similarity(a: &Embedding, b: &Embedding) -> i32 {
    let sum = |x: &Embedding, y: &Embedding| x.iter().zip(y).map(|(&p, &q)| p as i64 * q as i64).sum::<i64>();
    let lengths = ((sum(a, a) * sum(b, b)) as u64).isqrt() as i64;
    if lengths == 0 {
        return 0;
    }
    (sum(a, b) * 1000 / lengths) as i32
}

/// Does `seen` show the face of `template`?
pub fn matches(seen: &Embedding, template: &Embedding) -> bool { similarity(seen, template) >= PARSED.threshold }

/// Pictures of one face on their way to a template: their embeddings, each
/// brought to the same length, added up.
#[derive(Clone)]
pub struct Enrolment {
    sum: [i32; EMBEDDING_LEN],
    pictures: u32,
}

impl Default for Enrolment {
    fn default() -> Self { Self::new() }
}

impl Enrolment {
    pub fn new() -> Self { Enrolment { sum: [0; EMBEDDING_LEN], pictures: 0 } }

    pub fn pictures(&self) -> u32 { self.pictures }

    pub fn add(&mut self, seen: &Embedding) {
        let length = (seen.iter().map(|&v| v as i64 * v as i64).sum::<i64>() as u64).isqrt() as i32;
        for (sum, &v) in self.sum.iter_mut().zip(seen) {
            *sum += v as i32 * 1024 / length.max(1);
        }
        self.pictures += 1;
    }

    /// What is kept of the face: the direction of the sum.
    pub fn template(&self) -> Embedding {
        let largest = self.sum.iter().map(|v| v.abs()).max().unwrap_or(0).max(1);
        self.sum.map(|v| (v * 127 / largest) as i8)
    }
}

/// Pictures made for the tests, which show no face: a pattern, the same
/// pattern as a camera would see it a moment later, and another pattern. To
/// the model they are a face, that face again, and someone else's.
#[cfg(any(test, feature = "sim"))]
pub mod testing {
    use super::*;

    pub const OWNER: &Picture = include_bytes!("face/owner.gray");
    pub const OWNER_AGAIN: &Picture = include_bytes!("face/owner-again.gray");
    pub const STRANGER: &Picture = include_bytes!("face/stranger.gray");
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    /// The embeddings of the three test pictures, as dongle/face-model/export.py
    /// computed them with its own integer code.
    const ANSWERS: &[u8; 3 * EMBEDDING_LEN] = include_bytes!("face/answers.bin");

    fn answer(i: usize) -> Embedding { core::array::from_fn(|j| ANSWERS[i * EMBEDDING_LEN + j] as i8) }

    #[test]
    fn the_integers_are_those_of_the_model_as_it_was_measured() {
        for (i, picture) in [OWNER, OWNER_AGAIN, STRANGER].into_iter().enumerate() {
            assert_eq!(embed(picture), answer(i), "picture {i}");
        }
    }

    #[test]
    fn a_face_matches_itself_a_moment_later_and_not_another() {
        let owner = embed(OWNER);
        assert!(matches(&owner, &owner));
        assert!(matches(&embed(OWNER_AGAIN), &owner));
        assert!(!matches(&embed(STRANGER), &owner));
    }

    #[test]
    fn similarity_is_the_cosine_in_thousandths() {
        let mut a = [0i8; EMBEDDING_LEN];
        let mut b = [0i8; EMBEDDING_LEN];
        (a[0], b[0], b[1]) = (100, 60, 80);
        assert_eq!(similarity(&a, &a), 1000);
        assert_eq!(similarity(&a, &b), 600);
        b[0] = -60;
        assert_eq!(similarity(&a, &b), -600);
        // nothing to compare with: not a match, whatever the threshold
        assert_eq!(similarity(&a, &[0; EMBEDDING_LEN]), 0);
        assert!(!matches(&[0; EMBEDDING_LEN], &[0; EMBEDDING_LEN]));
    }

    #[test]
    fn a_template_is_the_direction_that_its_pictures_share() {
        let mut e = Enrolment::new();
        assert_eq!(e.pictures(), 0);
        e.add(&embed(OWNER));
        e.add(&embed(OWNER_AGAIN));
        assert_eq!(e.pictures(), 2);
        let template = e.template();
        assert!(matches(&embed(OWNER), &template) && matches(&embed(OWNER_AGAIN), &template));
        assert!(!matches(&embed(STRANGER), &template));

        // a long embedding weighs no more than a short one
        let mut a = [0i8; EMBEDDING_LEN];
        let mut b = [0i8; EMBEDDING_LEN];
        (a[0], b[1]) = (120, 10);
        let mut e = Enrolment::new();
        e.add(&a);
        e.add(&b);
        let t = e.template();
        assert_eq!((t[0], t[1]), (127, 127));
    }
}
