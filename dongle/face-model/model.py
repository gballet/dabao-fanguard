"""The dongle's face model, and how it is measured.

The model turns a picture of a face (64 x 64 pixels of grey) into 128
numbers, such that two pictures of one person give numbers that point the
same way. It is made of what the dongle's integer code
(dongle/fanguard-dongle-core/src/face.rs) can run: 3 x 3 convolutions over
one channel at a time, 1 x 1 convolutions across channels, and ReLU.
"""

import numpy as np
import torch
from torch import nn

SIDE = 64
EMBEDDING = 128
# Channels after the first convolution, then (stride, channels) of each block.
STEM = 16
BLOCKS = [(1, 32), (2, 64), (1, 64), (2, 128), (1, 128), (1, 128), (2, 256), (1, 256)]


def conv(cin, cout, k, stride=1, pad=0, groups=1, relu=True):
    layers = [nn.Conv2d(cin, cout, k, stride, pad, groups=groups, bias=False), nn.BatchNorm2d(cout)]
    if relu:
        layers.append(nn.ReLU(inplace=True))
    return nn.Sequential(*layers)


class Net(nn.Module):
    """`layers` is the list that export.py walks: each entry one convolution
    with its batch normalisation, and a ReLU or not."""

    def __init__(self):
        super().__init__()
        layers = [conv(1, STEM, 3, 2, 1)]
        cin, side = STEM, SIDE // 2
        for stride, cout in BLOCKS:
            layers.append(conv(cin, cin, 3, stride, 1, groups=cin))
            layers.append(conv(cin, cout, 1))
            cin, side = cout, side // stride
        # One weight per position and channel in place of an average: where
        # in the face a feature sits matters.
        layers.append(conv(cin, cin, side, groups=cin, relu=False))
        layers.append(conv(cin, EMBEDDING, 1, relu=False))
        self.layers = nn.Sequential(*layers)

    def forward(self, x):
        return self.layers(x).flatten(1)


def to_input(pictures):
    """Pictures as the dongle gets them (uint8, [N, 64, 64]) as the model's input."""
    return (pictures.float() - 128) / 128


def embed(net, pictures, batch=1024):
    net.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(pictures), batch):
            out.append(net(to_input(pictures[i : i + batch]).unsqueeze(1)))
    return torch.cat(out).numpy()


def cosines(embeddings, pairs):
    """The cosine between the two pictures of each pair in which both show a face."""
    e = embeddings.astype(np.float64)
    e /= np.maximum(np.linalg.norm(e, axis=1, keepdims=True), 1e-9)
    both = (pairs[:, 0] >= 0) & (pairs[:, 1] >= 0)
    return (e[pairs[both, 0]] * e[pairs[both, 1]]).sum(1), pairs[both, 2].astype(bool), both


def accuracy(cos, same, both):
    """LFW's protocol: the threshold is picked on nine tenths of the pairs
    and tried on the tenth, in turn. The pairs come in ten folds of 600."""
    fold = np.arange(len(both))[both] // 600
    hits = 0
    candidates = np.unique(np.round(cos, 3))
    for k in range(10):
        train, test = fold != k, fold == k
        best = max(candidates, key=lambda t: ((cos[train] >= t) == same[train]).mean())
        hits += ((cos[test] >= best) == same[test]).sum()
    return hits / len(cos)


def threshold_at(cos, same, false_accepts):
    """The lowest threshold at which at most this share of the pairs of two
    people passes, and the share of the pairs of one person that passes it."""
    t = float(np.quantile(cos[~same], 1 - false_accepts))
    return t, float((cos[same] >= t).mean())
