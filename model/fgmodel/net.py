"""The network: per-field embeddings, a 1x1 projection, residual blocks of
dilated convolutions over the whole window (not causal: each request is read
again in the light of the newest one), and a head on the current request
plus a max over the window.

Shapes for the default size (C=128, D=12, 39 fields, W=64):
- embeddings: 9 hashed fields x 512 x 12 + the rest, about 70k weights;
- projection 468 -> 128: 60k;
- 3 blocks x 2 convolutions of 128 x 128 x 3: 295k;
- head 256 -> 64 -> 1: 16k.
About 440k weights, 440 KiB at 8 bits; about 23M multiply-adds per request.
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F

from . import features

DILATIONS = (1, 2, 4, 8, 16, 1)


class Net(nn.Module):
    def __init__(self, C: int = 128, D: int = 12, hidden: int = 64, dilations=DILATIONS):
        super().__init__()
        self.C, self.D, self.dil = C, D, tuple(dilations)
        self.emb = nn.ModuleList(nn.Embedding(v, D) for v in features.VOCAB)
        for e in self.emb:
            nn.init.normal_(e.weight, std=0.3)
        self.proj = nn.Conv1d(D * features.N_FIELDS, C, 1)
        self.convs = nn.ModuleList(nn.Conv1d(C, C, 3, dilation=d, padding=d) for d in self.dil)
        self.fc1 = nn.Linear(2 * C, hidden)
        self.fc2 = nn.Linear(hidden, 1)

    def embed(self, x):
        """x: [N, W, F] ints, -1 for empty -> [N, F*D, W], and mask [N, 1, W]."""
        valid = (x[:, :, 0] >= 0)
        xs = x.clamp_min(0)
        parts = [e(xs[:, :, i]) for i, e in enumerate(self.emb)]
        h = torch.cat(parts, -1) * valid[..., None]
        return h.transpose(1, 2), valid[:, None, :].float()

    def forward(self, x, return_acts=False):
        acts = {}
        e, m = self.embed(x)
        acts["x0"] = e
        h = F.relu(self.proj(e)) * m
        acts["h0"] = h
        for j in range(0, len(self.convs), 2):
            a = F.relu(self.convs[j](h)) * m
            acts[f"a{j // 2}"] = a
            h = F.relu(h + self.convs[j + 1](a)) * m
            acts[f"h{j // 2 + 1}"] = h
        z = torch.cat([h[:, :, -1], h.max(-1).values], 1)
        u = F.relu(self.fc1(z))
        acts["u"] = u
        out = self.fc2(u).squeeze(-1)
        return (out, acts) if return_acts else out

    def macs(self, W: int = features.W) -> int:
        n = self.proj.in_channels * self.C * W
        n += sum(c.in_channels * c.out_channels * 3 * W for c in self.convs)
        n += self.fc1.in_features * self.fc1.out_features + self.fc2.in_features
        return n

    def n_weights(self) -> int:
        return sum(p.numel() for n, p in self.named_parameters() if not n.endswith("bias"))
