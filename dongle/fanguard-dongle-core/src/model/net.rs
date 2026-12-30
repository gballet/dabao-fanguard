//! The integer network, read from the blob that `model/export.py` writes.
//! The reference is `model/fgmodel/qint.py`: same arithmetic, same results.

use super::features::{N_FIELDS, W};

fn u32_at(b: &[u8], o: &mut usize) -> Option<u32> {
    let v = u32::from_le_bytes(b.get(*o..*o + 4)?.try_into().ok()?);
    *o += 4;
    Some(v)
}

fn i32s(b: &[u8], o: &mut usize, n: usize) -> Option<Vec<i32>> {
    let s = b.get(*o..*o + 4 * n)?;
    *o += 4 * n;
    Some(s.chunks_exact(4).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect())
}

fn i8s<'a>(b: &'a [u8], o: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = b.get(*o..*o + n)?;
    *o += n;
    Some(s)
}

struct Layer<'a> {
    w: &'a [u8], // int8, row-major [out][...]
    b: Vec<i32>,
    m: Vec<i32>,
    s: u32,
}

struct Block<'a> {
    a: Layer<'a>,
    b: Layer<'a>,
    mr: i32,
}

pub struct Net<'a> {
    pub d: usize,
    pub c: usize,
    pub h: usize,
    dil: Vec<usize>,
    vocab: Vec<usize>,
    pub threshold: i32,
    emb: Vec<&'a [u8]>,
    proj: Layer<'a>,
    blocks: Vec<Block<'a>>,
    fc1: Layer<'a>,
    fc2_w: &'a [u8],
    fc2_b: i32,
}

#[inline]
fn requant(acc: i64, m: i32, s: u32) -> i8 {
    let v = (acc * m as i64 + (1i64 << (s - 1))) >> s;
    v.clamp(0, 127) as i8
}

#[inline]
fn dot(a: &[i8], w: &[u8]) -> i32 {
    let mut acc = 0i32;
    for (x, y) in a.iter().zip(w) {
        acc += *x as i32 * (*y as i8) as i32;
    }
    acc
}

impl<'a> Net<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Net<'a>> {
        if b.get(..4)? != b"FGM1" {
            return None;
        }
        let mut o = 4;
        let mut u = || u32_at(b, &mut o);
        if u()? != 1 {
            return None;
        }
        let (w, f, d, c, h, nb) = (u()? as usize, u()? as usize, u()? as usize, u()? as usize, u()? as usize, u()? as usize);
        if w != W || f != N_FIELDS {
            return None;
        }
        let mut dil = Vec::new();
        for _ in 0..2 * nb {
            dil.push(u()? as usize);
        }
        let mut vocab = Vec::new();
        for _ in 0..f {
            vocab.push(u()? as usize);
        }
        let threshold = u()? as i32;
        let mut emb = Vec::new();
        for &v in &vocab {
            emb.push(i8s(b, &mut o, v * d)?);
        }
        let layer = |o: &mut usize, n_out: usize, n_in: usize| -> Option<Layer<'a>> {
            let w = i8s(b, o, n_out * n_in)?;
            let bias = i32s(b, o, n_out)?;
            let m = i32s(b, o, n_out)?;
            Some(Layer { w, b: bias, m, s: u32_at(b, o)? })
        };
        let proj = layer(&mut o, c, f * d)?;
        let mut blocks = Vec::new();
        for _ in 0..nb {
            let a = layer(&mut o, c, 3 * c)?;
            let w = i8s(b, &mut o, c * 3 * c)?;
            let bias = i32s(b, &mut o, c)?;
            let m = i32s(b, &mut o, c)?;
            let mr = i32s(b, &mut o, 1)?[0];
            let s = u32_at(b, &mut o)?;
            blocks.push(Block { a, b: Layer { w, b: bias, m, s }, mr });
        }
        let fc1 = layer(&mut o, h, 2 * c)?;
        let fc2_w = i8s(b, &mut o, h)?;
        let fc2_b = i32s(b, &mut o, 1)?[0];
        (o == b.len()).then_some(Net { d, c, h, dil, vocab, threshold, emb, proj, blocks, fc1, fc2_w, fc2_b })
    }

    /// Multiply-adds per call of `score`.
    pub fn macs(&self) -> usize {
        let fd = self.vocab.len() * self.d;
        W * fd * self.c + self.blocks.len() * 2 * W * 3 * self.c * self.c + 2 * self.c * self.h + self.h
    }

    /// Bytes of scratch memory `score` uses (activations), besides the window.
    pub fn scratch_bytes(&self) -> usize {
        W * self.vocab.len() * self.d + 3 * W * self.c + 2 * self.c + self.h
    }

    /// 3-tap convolution with dilation `dil` over the window; rows of `x`
    /// that are empty slots are zero.
    fn conv(&self, l: &Layer, x: &[i8], dil: usize, w_i: usize, co: usize) -> i64 {
        let c = self.c;
        let mut acc = l.b[co] as i64;
        for k in 0..3 {
            let pos = w_i as isize + (k as isize - 1) * dil as isize;
            if pos < 0 || pos >= W as isize {
                continue;
            }
            let p = pos as usize;
            acc += dot(&x[p * c..(p + 1) * c], &l.w[(co * 3 + k) * c..(co * 3 + k + 1) * c]) as i64;
        }
        acc
    }

    /// The score of a window; the request gets a warning if it is above
    /// `threshold`.
    pub fn score(&self, win: &[[i32; N_FIELDS]; W]) -> i64 {
        let (d, c) = (self.d, self.c);
        let fd = self.vocab.len() * d;
        let valid: Vec<bool> = win.iter().map(|r| r[0] >= 0).collect();
        let mut x0 = vec![0i8; W * fd];
        for (wi, row) in win.iter().enumerate() {
            if !valid[wi] {
                continue;
            }
            for (f, &v) in row.iter().enumerate() {
                let v = v.max(0) as usize;
                let src = &self.emb[f][v * d..(v + 1) * d];
                for (dst, s) in x0[wi * fd + f * d..wi * fd + (f + 1) * d].iter_mut().zip(src) {
                    *dst = *s as i8;
                }
            }
        }
        let mut h = vec![0i8; W * c];
        for wi in 0..W {
            if !valid[wi] {
                continue;
            }
            for co in 0..c {
                let acc = self.proj.b[co] as i64 + dot(&x0[wi * fd..(wi + 1) * fd], &self.proj.w[co * fd..(co + 1) * fd]) as i64;
                h[wi * c + co] = requant(acc, self.proj.m[co], self.proj.s);
            }
        }
        let mut a = vec![0i8; W * c];
        let mut h2 = vec![0i8; W * c];
        for (k, blk) in self.blocks.iter().enumerate() {
            for wi in 0..W {
                for co in 0..c {
                    a[wi * c + co] = if valid[wi] {
                        requant(self.conv(&blk.a, &h, self.dil[2 * k], wi, co), blk.a.m[co], blk.a.s)
                    } else {
                        0
                    };
                }
            }
            for wi in 0..W {
                for co in 0..c {
                    h2[wi * c + co] = if valid[wi] {
                        let acc = self.conv(&blk.b, &a, self.dil[2 * k + 1], wi, co) * blk.b.m[co] as i64
                            + h[wi * c + co] as i64 * blk.mr as i64;
                        ((acc + (1i64 << (blk.b.s - 1))) >> blk.b.s).clamp(0, 127) as i8
                    } else {
                        0
                    };
                }
            }
            std::mem::swap(&mut h, &mut h2);
        }
        let mut z = vec![0i8; 2 * c];
        for co in 0..c {
            z[co] = h[(W - 1) * c + co];
            z[c + co] = (0..W).map(|wi| h[wi * c + co]).max().unwrap();
        }
        let mut s = self.fc2_b as i64;
        for j in 0..self.h {
            let acc = self.fc1.b[j] as i64 + dot(&z, &self.fc1.w[j * 2 * c..(j + 1) * 2 * c]) as i64;
            s += requant(acc, self.fc1.m[j], self.fc1.s) as i64 * (self.fc2_w[j] as i8) as i64;
        }
        s
    }
}
