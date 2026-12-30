"""8-bit integer version of the network, as the dongle runs it.

Arithmetic, which the Rust code (`fanguard-dongle-core/src/model.rs`) repeats
exactly:
- weights int8, one scale per output channel; activations int8 (0..127 after
  ReLU), one scale per tensor; biases int32;
- products summed in int32 (they fit: at most 468 x 127 x 127);
- requantization: `y = clamp((acc * M + 2^(S-1)) >> S, 0, 127)` in int64, with
  an arithmetic shift; M and S per layer (M per output channel);
- a residual block adds the shortcut in the same sum: `acc_b * Mb[c] + h * Mr`;
- empty window slots are zero after every layer;
- the score is the int32 output of the last layer; the threshold is an int32.
"""

from __future__ import annotations

import struct

import numpy as np
import torch

from . import features
from .net import Net

ACTS = ("x0", "h0", "a0", "h1", "a1", "h2", "a2", "h3", "u")


def rshift(x: np.ndarray, S: int) -> np.ndarray:
    return (x + (np.int64(1) << np.int64(S - 1))) >> np.int64(S)


def mult_shift(ratios: np.ndarray, cap_bits: int = 31):
    """Ratios -> (M int64 array, S) with M < 2^cap_bits."""
    r = np.asarray(ratios, np.float64)
    top = float(np.max(np.abs(r)))
    S = 30
    while S > 4 and top * (1 << S) >= (1 << cap_bits) - 1:
        S -= 1
    M = np.round(r * (1 << S)).astype(np.int64)
    return M, S


@torch.no_grad()
def calibrate(model: Net, X: np.ndarray, pct: float = 99.99) -> dict:
    model = model.cpu().eval()
    vals = {k: [] for k in ACTS}
    for i in range(0, len(X), 2048):
        _, acts = model(torch.from_numpy(X[i:i + 2048]), return_acts=True)
        for k in ACTS:
            if k == "x0":
                continue
            v = acts[k].abs().flatten()
            v = v[v > 0]
            if len(v):
                vals[k].append(v[torch.randperm(len(v))[:200_000]].numpy())
    sc = {}
    for k in ACTS[1:]:
        v = np.concatenate(vals[k])
        sc[k] = float(np.percentile(v, pct)) / 127.0
    emax = max(float(e.weight.abs().max()) for e in model.emb)
    sc["x0"] = emax / 127.0
    return sc


def _qw(w: np.ndarray):
    """Per-output-channel symmetric int8; w is [out, ...]."""
    flat = w.reshape(w.shape[0], -1)
    s = np.maximum(np.abs(flat).max(1), 1e-12) / 127.0
    q = np.clip(np.round(flat / s[:, None]), -127, 127).astype(np.int8).reshape(w.shape)
    return q, s


def quantize(model: Net, sc: dict) -> dict:
    m = model.cpu().eval()
    Q = dict(W=features.W, F=features.N_FIELDS, D=m.D, C=m.C, H=m.fc1.out_features, dil=list(m.dil),
             vocab=list(features.VOCAB), scales=sc)
    se = sc["x0"]
    Q["emb"] = [np.clip(np.round(e.weight.detach().numpy() / se), -127, 127).astype(np.int8) for e in m.emb]

    def layer(w, b, s_in, s_out):
        wq, sw = _qw(w)
        bq = np.round(b / (s_in * sw)).astype(np.int64)
        M, S = mult_shift(s_in * sw / s_out)
        return dict(w=wq, b=bq, M=M, S=S, sw=sw)

    Q["proj"] = layer(m.proj.weight.detach().numpy()[:, :, 0], m.proj.bias.detach().numpy(), se, sc["h0"])
    Q["blocks"] = []
    for j in range(0, len(m.convs), 2):
        k = j // 2
        h_in, a, h_out = sc[f"h{k}"], sc[f"a{k}"], sc[f"h{k + 1}"]
        ca = layer(m.convs[j].weight.detach().numpy(), m.convs[j].bias.detach().numpy(), h_in, a)
        wb, swb = _qw(m.convs[j + 1].weight.detach().numpy())
        bb = np.round(m.convs[j + 1].bias.detach().numpy() / (a * swb)).astype(np.int64)
        ratios = np.concatenate([a * swb / h_out, [h_in / h_out]])
        Mall, S = mult_shift(ratios)
        Q["blocks"].append(dict(a=ca, b=dict(w=wb, b=bb, M=Mall[:-1], S=S, Mr=int(Mall[-1]))))
    Q["fc1"] = layer(m.fc1.weight.detach().numpy(), m.fc1.bias.detach().numpy(), sc[f"h{len(m.convs) // 2}"], sc["u"])
    w2, s2 = _qw(m.fc2.weight.detach().numpy())
    Q["fc2"] = dict(w=w2[0], b=int(np.round(float(m.fc2.bias.detach()[0]) / (sc["u"] * s2[0]))), s=float(sc["u"] * s2[0]))
    return Q


def _mm(a: np.ndarray, w: np.ndarray) -> np.ndarray:
    """Exact integer matmul through float64: a [..., K] int, w [N, K] int -> [..., N] int64."""
    return np.rint(a.astype(np.float64) @ w.astype(np.float64).T).astype(np.int64)


def _shift(x: np.ndarray, off: int) -> np.ndarray:
    """out[:, w] = x[:, w + off], zero outside; x [N, W, C]."""
    out = np.zeros_like(x)
    W = x.shape[1]
    if off >= 0:
        out[:, :W - off] = x[:, off:]
    else:
        out[:, -off:] = x[:, :W + off]
    return out


def _conv(x, w, dil):
    """x [N, W, Cin] int8 values, w [Cout, Cin, 3] int8 -> [N, W, Cout] int64."""
    acc = 0
    for k in range(3):
        acc = acc + _mm(_shift(x, (k - 1) * dil), w[:, :, k])
    return acc


def infer(Q: dict, X: np.ndarray) -> np.ndarray:
    """Integer scores for windows X [N, W, F] (-1 for empty)."""
    valid = X[:, :, 0] >= 0
    vm = valid[..., None].astype(np.int64)
    xs = np.clip(X, 0, None)
    x0 = np.concatenate([Q["emb"][f][xs[:, :, f]] for f in range(Q["F"])], -1).astype(np.int64) * vm
    p = Q["proj"]
    h = np.clip(rshift((_mm(x0, p["w"]) + p["b"]) * p["M"], p["S"]), 0, 127) * vm
    dil = Q["dil"]
    for k, blk in enumerate(Q["blocks"]):
        a_, b_ = blk["a"], blk["b"]
        a = np.clip(rshift((_conv(h, a_["w"], dil[2 * k]) + a_["b"]) * a_["M"], a_["S"]), 0, 127) * vm
        acc = (_conv(a, b_["w"], dil[2 * k + 1]) + b_["b"]) * b_["M"] + h * b_["Mr"]
        h = np.clip(rshift(acc, b_["S"]), 0, 127) * vm
    z = np.concatenate([h[:, -1, :], h.max(1)], -1)
    f1 = Q["fc1"]
    u = np.clip(rshift((_mm(z, f1["w"]) + f1["b"]) * f1["M"], f1["S"]), 0, 127)
    return _mm(u, Q["fc2"]["w"][None, :])[:, 0] + Q["fc2"]["b"]


# ------------------------------------------------------------------ export

MAGIC = b"FGM1"


def export(Q: dict, threshold: int) -> bytes:
    """The blob the dongle includes. Little endian. Layout:
    magic, u32 version=1, u32 W F D C H NB(blocks), u32 dil[2*NB], u32 vocab[F],
    i32 threshold, then i8 tables (vocab[f] x D each), then
    proj: i8 w[C][F*D], i32 b[C], i32 M[C], u32 S;
    each block: conv a: i8 w[C][3][C] (out, tap, in), i32 b[C], i32 M[C], u32 S;
                conv b: i8 w[C][3][C], i32 b[C], i32 M[C], i32 Mr, u32 S;
    fc1: i8 w[H][2C], i32 b[H], i32 M[H], u32 S; fc2: i8 w[H], i32 b."""
    out = bytearray(MAGIC)
    nb = len(Q["blocks"])
    out += struct.pack("<7I", 1, Q["W"], Q["F"], Q["D"], Q["C"], Q["H"], nb)
    out += struct.pack(f"<{2 * nb}I", *Q["dil"])
    out += struct.pack(f"<{Q['F']}I", *Q["vocab"])
    out += struct.pack("<i", threshold)
    for t in Q["emb"]:
        out += t.astype(np.int8).tobytes()

    def i32(a):
        a = np.asarray(a, np.int64)
        assert np.all(np.abs(a) < 2**31), "does not fit in i32"
        return a.astype("<i4").tobytes()

    p = Q["proj"]
    out += p["w"].astype(np.int8).tobytes() + i32(p["b"]) + i32(p["M"]) + struct.pack("<I", p["S"])
    for blk in Q["blocks"]:
        a, b = blk["a"], blk["b"]
        out += np.ascontiguousarray(a["w"].transpose(0, 2, 1)).astype(np.int8).tobytes() + i32(a["b"]) + i32(a["M"])
        out += struct.pack("<I", a["S"])
        out += np.ascontiguousarray(b["w"].transpose(0, 2, 1)).astype(np.int8).tobytes() + i32(b["b"]) + i32(b["M"])
        out += i32([b["Mr"]]) + struct.pack("<I", b["S"])
    f1 = Q["fc1"]
    out += f1["w"].astype(np.int8).tobytes() + i32(f1["b"]) + i32(f1["M"]) + struct.pack("<I", f1["S"])
    out += Q["fc2"]["w"].astype(np.int8).tobytes() + i32([Q["fc2"]["b"]])
    return bytes(out)
