"""Trains the dongle's face model on the faces that prepare.py cut out.

    train.py OUT [EPOCHS]

Reads OUT/celeba.npy and the rest; writes OUT/model.pt after every epoch.
The model learns to tell the people of CelebA apart (CosFace loss), and is
measured on the pairs of LFW, which it never trains on.

Every picture is changed a little each time it is shown, in the ways a
picture from a camera at a desk differs from the next: where the detector
puts the face, how the head is held, how the light falls.
"""

import math
import sys
import time

import numpy as np
import torch
import torch.nn.functional as F

from model import EMBEDDING, SIDE, Net, accuracy, cosines, embed, threshold_at

WIDE = 96
BATCH = 256
PEAK_LR = 0.1
WEIGHT_DECAY = 5e-4
SCALE, MARGIN = 32.0, 0.30  # CosFace
# fg_face_normalize() in src/facecrop.c
TARGET_SPREAD, MAX_GAIN = 56.0, 4.0


def normalize(x):
    mean = x.mean((1, 2, 3), keepdim=True)
    spread = x.std((1, 2, 3), keepdim=True)
    gain = (TARGET_SPREAD / spread.clamp(min=1e-3)).clamp(max=MAX_GAIN)
    return (128 + (x - mean) * gain).round().clamp(0, 255)


def augment(wide):
    """[N, 96, 96] uint8 -> [N, 1, 64, 64], in the dongle's pixel values."""
    n = len(wide)
    x = wide.float().unsqueeze(1)

    def rand(lo, hi):
        return torch.empty(n).uniform_(lo, hi)

    # Where the detector puts the face: its size, a turn of the head, the
    # middle; and which way round.
    zoom = SIDE / WIDE * rand(0.88, 1.14)
    turn = rand(-10, 10) * math.pi / 180
    flip = torch.where(torch.rand(n) < 0.5, -1.0, 1.0)
    theta = torch.zeros(n, 2, 3)
    theta[:, 0, 0] = zoom * torch.cos(turn) * flip
    theta[:, 0, 1] = -zoom * torch.sin(turn)
    theta[:, 1, 0] = zoom * torch.sin(turn) * flip
    theta[:, 1, 1] = zoom * torch.cos(turn)
    theta[:, :, 2] = torch.empty(n, 2).uniform_(-0.07, 0.07) * 2 * SIDE / WIDE
    grid = F.affine_grid(theta, (n, 1, SIDE, SIDE), align_corners=False)
    x = F.grid_sample(x, grid, mode="bilinear", padding_mode="border", align_corners=False)

    # The light: how the camera maps it, and from which side it comes.
    gamma = torch.exp(rand(-0.4, 0.4)).view(n, 1, 1, 1)
    x = 255 * (x / 255).clamp(min=1e-4) ** gamma
    ramp = torch.linspace(-1, 1, SIDE)
    slope = torch.empty(n, 2).uniform_(-0.35, 0.35)
    x = x * (1 + slope[:, 0].view(n, 1, 1, 1) * ramp.view(1, 1, 1, SIDE) + slope[:, 1].view(n, 1, 1, 1) * ramp.view(1, 1, SIDE, 1))
    # A camera out of focus, and its noise.
    soft = torch.rand(n) < 0.3
    x[soft] = F.avg_pool2d(F.pad(x[soft], (1, 1, 1, 1), mode="replicate"), 3, 1)
    x = x + torch.randn_like(x) * rand(0, 5).view(n, 1, 1, 1)
    return (normalize(x.clamp(0, 255)) - 128) / 128


def measure(net, lfw, pairs):
    cos, same, both = cosines(embed(net, lfw), pairs)
    _, pass_1 = threshold_at(cos, same, 0.01)
    return accuracy(cos, same, both), pass_1


def main():
    out = sys.argv[1]
    epochs = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    torch.manual_seed(1)
    faces = torch.from_numpy(np.load(f"{out}/celeba.npy"))
    # CelebA numbers its people with gaps
    _, who = np.unique(np.load(f"{out}/celeba_ids.npy"), return_inverse=True)
    who = torch.from_numpy(who)
    people = int(who.max()) + 1
    lfw = torch.from_numpy(np.load(f"{out}/lfw.npy"))
    pairs = np.load(f"{out}/lfw_pairs.npy")

    net = Net()
    # One direction per person: a picture's numbers must point its person's way.
    centres = torch.nn.Parameter(torch.randn(people, EMBEDDING) * 0.01)
    steps = epochs * (len(faces) // BATCH)
    opt = torch.optim.SGD(list(net.parameters()) + [centres], lr=PEAK_LR, momentum=0.9, nesterov=True, weight_decay=WEIGHT_DECAY)
    warmup = len(faces) // BATCH
    schedule = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warmup if s < warmup else 0.5 * (1 + math.cos(math.pi * (s - warmup) / (steps - warmup)))
    )
    print(f"{len(faces)} faces of {people} people; {sum(p.numel() for p in net.parameters())} weights", flush=True)

    for epoch in range(epochs):
        net.train()
        start, seen, total, right = time.time(), 0, 0.0, 0
        order = torch.randperm(len(faces))
        for i in range(0, len(order) - BATCH + 1, BATCH):
            idx = order[i : i + BATCH]
            labels = who[idx]
            cos = F.normalize(net(augment(faces[idx]))) @ F.normalize(centres).T
            loss = F.cross_entropy(SCALE * (cos - MARGIN * F.one_hot(labels, people)), labels)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            schedule.step()
            seen += len(idx)
            total += loss.item() * len(idx)
            right += (cos.argmax(1) == labels).sum().item()
        acc, pass_1 = measure(net, lfw, pairs)
        torch.save(net.state_dict(), f"{out}/model.pt")
        print(
            f"epoch {epoch + 1}/{epochs}: loss {total / seen:.3f}, names its person {100 * right / seen:.1f}%; "
            f"LFW {100 * acc:.2f}%, passes {100 * pass_1:.1f}% at 1% false accepts; {time.time() - start:.0f} s",
            flush=True,
        )


if __name__ == "__main__":
    main()
