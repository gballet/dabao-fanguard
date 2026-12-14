"""Turns the trained model into the integers that the dongle computes with.

    export.py OUT

Reads OUT/model.pt and the faces that prepare.py cut out. Writes to
OUT/export what goes into dongle/fanguard-dongle-core/src/face: model.bin
(its layout is described in face.rs), three test pictures and answers.bin,
their embeddings; and report.txt, the measurements.

Every activation becomes 8 bits and every weight 8 bits, each with a scale:
the real number is scale * (integer - zero). The scales of the activations
come from what the trained model does on a sample of faces. The dongle's
arithmetic is done here too, in `Integers`, bit for bit, and it is this that
is measured on LFW: the numbers in the report are those of the dongle.
"""

import math
import pathlib
import struct
import sys

import numpy as np
import torch
import torch.nn.functional as F

from model import EMBEDDING, SIDE, Net, accuracy, cosines, embed, threshold_at
from train import augment, normalize

# The share of pairs of two different people of LFW that the threshold lets
# pass as one.
FALSE_ACCEPTS = 0.005


def fold(block):
    """A convolution and its batch normalisation as one convolution."""
    conv, bn = block[0], block[1]
    k = bn.weight / torch.sqrt(bn.running_var + bn.eps)
    return conv, (conv.weight * k.view(-1, 1, 1, 1)).detach().double(), (bn.bias - bn.running_mean * k).detach().double()


class Layer:
    pass


def quantize(net, sample, share):
    """The layers as integers. `sample`: pictures as the model's input.
    `share`: of the values that a layer gives on them, the share that its 8
    bits can tell apart; what is larger counts as the largest of those."""
    layers = []
    x = sample.double()
    scale_in, zero_in = 1 / 128, 128
    for block in net.layers:
        conv, weight, bias = fold(block)
        relu = len(block) == 3
        x = F.conv2d(x, weight, bias, conv.stride, conv.padding, groups=conv.groups)
        if relu:
            x = x.clamp(min=0)
        top = float(torch.quantile(x.abs().flatten()[:: max(1, x.numel() // 4_000_000)], share))
        l = Layer()
        l.depthwise = conv.groups > 1
        l.kernel, l.stride, l.pad = conv.kernel_size[0], conv.stride[0], conv.padding[0]
        l.cin, l.cout = conv.in_channels, conv.out_channels
        l.zero_in, l.zero_out = zero_in, 0 if relu else 128
        scale_out = top / (255 if relu else 127)
        scale_w = weight.abs().amax((1, 2, 3)).clamp(min=1e-12) / 127
        l.weight = torch.round(weight / scale_w.view(-1, 1, 1, 1)).clamp(-127, 127)
        l.bias = torch.round(bias / (scale_in * scale_w)) - zero_in * l.weight.sum((1, 2, 3))
        assert l.bias.abs().max() < 2**31
        l.multiplier, l.shift = [], []
        for m in (scale_in * scale_w / scale_out).tolist():
            mantissa, exponent = math.frexp(m)  # m = mantissa * 2**exponent, mantissa in [0.5, 1)
            multiplier, shift = round(mantissa * 2**31), 31 - exponent
            if multiplier == 2**31:
                multiplier, shift = multiplier // 2, shift - 1
            assert 1 <= shift <= 62 and multiplier < 2**31
            l.multiplier.append(multiplier)
            l.shift.append(shift)
        layers.append(l)
        scale_in, zero_in = scale_out, l.zero_out
    return layers


class Integers:
    """The dongle's arithmetic (face.rs). The sums stay far below 2**53, so
    64-bit floating point adds them up exactly."""

    def __init__(self, layers):
        self.layers = layers

    def embed(self, pictures, batch=512):
        out = []
        for i in range(0, len(pictures), batch):
            x = pictures[i : i + batch].double().unsqueeze(1)
            for l in self.layers:
                x = F.pad(x, (l.pad,) * 4, value=l.zero_in)
                sums = F.conv2d(x, l.weight, l.bias, l.stride, groups=l.cout if l.depthwise else 1).long()
                assert sums.abs().max() < 2**31
                multiplier = torch.tensor(l.multiplier).view(1, -1, 1, 1)
                shift = torch.tensor(l.shift).view(1, -1, 1, 1)
                x = (((sums * multiplier + (1 << (shift - 1))) >> shift) + l.zero_out).clamp(0, 255).double()
            out.append(x.flatten(1).long() - 128)
        return torch.cat(out).numpy()


def similarity(a, b):
    """face.rs: the cosine in thousandths, rounded towards zero."""
    a, b = [int(v) for v in a], [int(v) for v in b]
    dot = sum(p * q for p, q in zip(a, b))
    lengths = math.isqrt(sum(p * p for p in a) * sum(q * q for q in b))
    if lengths == 0:
        return 0
    thousandths = abs(dot) * 1000 // lengths
    return thousandths if dot >= 0 else -thousandths


def write_model(path, layers, threshold):
    out = bytearray(b"FGFACE1\0")
    out += struct.pack("<4H", SIDE, EMBEDDING, len(layers), threshold)
    macs = 0
    for l in layers:
        out += struct.pack("<4B2H2BH", l.depthwise, l.kernel, l.stride, l.pad, l.cin, l.cout, l.zero_in, l.zero_out, 0)
        out += struct.pack(f"<{l.cout}i", *[int(v) for v in l.bias.tolist()])
        out += struct.pack(f"<{l.cout}i", *l.multiplier)
        out += bytes(l.shift) + bytes(-l.cout % 4)
        # [out][in][row][column] -> [out][row][column][in]; depthwise: [row][column][channel]
        w = l.weight.permute(2, 3, 0, 1) if l.depthwise else l.weight.permute(0, 2, 3, 1)
        w = w.to(torch.int8).numpy().tobytes()
        out += w + bytes(-len(w) % 4)
        macs += len(w) * l.out_side**2
    pathlib.Path(path).write_bytes(out)
    return len(out), macs


def unlike(net, owner, start):
    """Changes the picture `start`, step by step, until the model sees in it
    a face that is nothing like the one it sees in `owner`."""
    target = F.normalize(net((owner - 128) / 128)).detach()
    x = start.clone().requires_grad_(True)
    opt = torch.optim.Adam([x], lr=2.0)
    for _ in range(100):
        loss = (F.normalize(net((x - 128) / 128)) * target).sum()
        opt.zero_grad()
        loss.backward()
        opt.step()
        x.data.clamp_(0, 255)
    return x.detach().round()


def test_pictures(net, integers, threshold):
    """Three pictures that show no face: a pattern, the pattern as a camera
    would see it a moment later, and another pattern. To the model the first
    two are one face, by a wide margin, and the third is another: left to
    itself, the model sees much the same face in any two patterns, so the
    third is made to differ (`unlike`)."""
    for seed in range(100):
        g = torch.Generator().manual_seed(seed)

        def pattern():
            coarse = torch.rand(1, 1, 8, 8, generator=g) * 255
            return F.interpolate(coarse, size=SIDE, mode="bicubic", align_corners=False).clamp(0, 255)

        owner = normalize(pattern())
        again = normalize((torch.roll(owner, shifts=(1, 1), dims=(2, 3)) + torch.randn(owner.shape, generator=g) * 3).clamp(0, 255))
        stranger = unlike(net, owner, pattern())
        pictures = torch.cat([owner, again, stranger]).squeeze(1).to(torch.uint8)
        answers = integers.embed(pictures)
        if similarity(answers[0], answers[1]) >= threshold + 150 and similarity(answers[0], answers[2]) <= threshold - 250:
            return pictures.numpy(), answers
    raise SystemExit("found no test pictures that the model tells apart")


def main():
    out = pathlib.Path(sys.argv[1])
    torch.manual_seed(1)
    net = Net()
    net.load_state_dict(torch.load(out / "model.pt"))
    net.eval()
    faces = torch.from_numpy(np.load(out / "celeba.npy", mmap_mode="r")[:4096].copy())
    lfw = torch.from_numpy(np.load(out / "lfw.npy"))
    pairs = np.load(out / "lfw_pairs.npy")

    # The model's input, and the same pictures as the dongle gets them. Half
    # of them set the scales; the other half says which way of setting them
    # keeps the integers nearest to the model.
    sample = augment(faces)
    pictures = (sample.squeeze(1) * 128 + 128).round().to(torch.uint8)
    half = len(sample) // 2
    wanted = embed(net, pictures[half:]).astype(np.float64)
    wanted /= np.linalg.norm(wanted, axis=1, keepdims=True)
    best = None
    for share in (0.999, 0.9999, 0.99999, 1.0):
        layers = quantize(net, sample[:half], share)
        side = SIDE
        for l in layers:
            side = (side + 2 * l.pad - l.kernel) // l.stride + 1
            l.out_side = side
        got = Integers(layers).embed(pictures[half:]).astype(np.float64)
        got /= np.maximum(np.linalg.norm(got, axis=1, keepdims=True), 1e-9)
        agreement = float((wanted * got).sum(1).mean())
        if best is None or agreement > best[0]:
            best = (agreement, share, layers)
    agreement, share, layers = best
    integers = Integers(layers)

    report = [f"Integers: each layer tells apart {100 * share:g}% of its values; the cosine between what the"]
    report.append(f"model gives for a face and what the integers give for it is {agreement:.4f} on average.")
    cos_f, same, both = cosines(embed(net, lfw), pairs)
    cos_i, _, _ = cosines(integers.embed(lfw).astype(np.float64), pairs)
    found = int(both.sum())
    report.append(f"LFW: {len(pairs)} pairs; in {found} of them the detector found a face in both pictures.")
    report.append("Of those pairs, told apart rightly (threshold picked on nine folds, tried on the tenth):")
    report.append(f"  as trained, in floating point  {100 * accuracy(cos_f, same, both):.2f}%")
    report.append(f"  in the dongle's integers        {100 * accuracy(cos_i, same, both):.2f}%")
    report.append("In the dongle's integers, with the threshold on the cosine such that of the pairs")
    report.append("of two people this share passes as one, of the pairs of one person there passes:")
    for share in (0.05, 0.01, 0.005, 0.001):
        t, passes = threshold_at(cos_i, same, share)
        report.append(f"  {100 * share:4.1f}% of two people: threshold {t:.3f}, {100 * passes:.1f}% of one person")
    threshold = math.ceil(1000 * threshold_at(cos_i, same, FALSE_ACCEPTS)[0])
    report.append(f"The threshold built in: {threshold} thousandths ({100 * FALSE_ACCEPTS:.1f}% of two people).")

    export = out / "export"
    export.mkdir(exist_ok=True)
    size, macs = write_model(export / "model.bin", layers, threshold)
    report.append(f"model.bin: {size} bytes, {len(layers)} layers, {macs} multiplications a picture.")
    pictures, answers = test_pictures(net, integers, threshold)
    for name, picture in zip(("owner", "owner-again", "stranger"), pictures):
        (export / f"{name}.gray").write_bytes(picture.tobytes())
    (export / "answers.bin").write_bytes(answers.astype(np.int8).tobytes())
    report.append(
        f"Test pictures: the pattern and itself a moment later {similarity(answers[0], answers[1])}, "
        f"the pattern and another {similarity(answers[0], answers[2])} thousandths."
    )
    (export / "report.txt").write_text("\n".join(report) + "\n")
    print("\n".join(report))


if __name__ == "__main__":
    main()
