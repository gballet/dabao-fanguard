# An on-device model for fanguard

A small neural network that runs on the Dabao dongle. It reads each access
request alongside the 63 before it, and warns when the pattern looks unlike
normal use. A warning asks for a longer press. The model never approves or
denies on its own.

Status: milestone 1. It is trained on a Mac on synthetic data, quantized to
8 bits, and runs in `fanguard-dongle-core` bit for bit equal to Python. It is
not wired into the firmware or the daemon yet, and nothing has run on a
board.

## Contents

| Path | What it is |
| :--- | :--- |
| `fgmodel/world.py`, `names.py`, `timeline.py` | The synthetic world: 8 kinds of user, their programs and files, 19 activities, background jobs, the user's own tools. It also models the dongle's answers and latencies, and nightly power cycles |
| `fgmodel/attacks/` | 8 attack families. They only produce request records |
| `fgmodel/heldout/CONTRACT.md` | The interface for families written by someone else (none yet) |
| `fgmodel/reqtext.py` | The `fanguard-request-v4` text the daemon would send |
| `fgmodel/features.py` | What the dongle remembers and the 40 numbers per request it computes from it |
| `fgmodel/net.py` | The network |
| `fgmodel/qint.py` | 8-bit quantization, the integer reference and the blob format |
| `train.py`, `export.py`, `evaluate.py` | Train on the Mac (MPS); quantize and write the blob and test vectors; run the test split once |
| `lofo.sh`, `lofo-variant.sh`, `final.sh` | Leave one attack family out of training, for each family; `final.sh` runs everything for the milestone |
| `rust-test.sh` | The dongle crate's tests, in the pinned Rust container |
| `BUDGET.md` | What the dongle can spend, and how that was worked out |
| `../dongle/fanguard-dongle-core/src/model/` | The same features and network in Rust, `no_std` |
| `../dongle/fanguard-dongle-core/model/` | The 8-bit blob and the test vectors |

## The network

- **Input.** Each request becomes 40 fields:
  - 13 names, hashed into 512 buckets: program, parents, file, service, ...;
  - 23 counts and times, as log buckets: how often this program asked for
    this kind of file since power-on, how long since, the process's age, ...;
  - 4 about how the dongle answered.

  Each field has its own 12-number embedding.
- **Body.** The 64 most recent requests go through:
  - a projection to 128 channels;
  - 3 residual blocks of dilated convolutions (dilations 1 to 16), so that
    every request is read in the light of all the others.
- **Head.** The newest position, together with a max over the window, goes
  through 256 → 64 → 1.
- **Size.** 433,088 weights and 22.8 million multiply-adds per request.
  The 8-bit blob is 441 KB.

All arithmetic on the dongle is integer:
- 8-bit weights and activations;
- 32-bit biases;
- a fixed-point multiply and shift after each layer.

## Results

**Training setup.**
- 3,000 synthetic hosts for training, 400 for validation, and 600 for the
  test (fresh seeds, read once).
- A host is a month of one user; 60% of hosts also see 1 to 4 episodes of
  one attack family.
- The warning threshold is set on validation, at 1 false warning per
  host-week.
- Training: 6,000 steps on the Mac (MPS), with field dropout 0.2 (whole
  fields hidden at random).

### Families seen in training (test split, `runs/final`)

**False warnings: 0.84 per host-week.**

| Family | Warned at the first request | Within the first three |
| :--- | ---: | ---: |
| injected | 0.97 | 0.99 |
| install_hook | 1.00 | 1.00 |
| masquerade | 1.00 | 1.00 |
| prompt_fatigue | 1.00 | 1.00 |
| riding_along | 1.00 | 1.00 |
| slow_drip | 1.00 | 1.00 |
| sweep_dropper | 0.97 | 1.00 |
| trusted_tools | 1.00 | 1.00 |

**The reference rule:** "first time this program asks for this kind of file
since power-on". It catches 0.85 to 1.00 of each family at the first request,
but with **36.8 false warnings per host-week**, 44 times as many.

### Families never seen in training (test split, `runs/final-lofo-*`)

Each row is a model trained without that family.

| Left out | First request | First three | False warnings per host-week |
| :--- | ---: | ---: | ---: |
| injected | 0.31 | 0.34 | 0.78 |
| install_hook | 0.14 | 0.76 | 0.91 |
| masquerade | 0.37 | 0.58 | 0.79 |
| prompt_fatigue | 0.98 | 0.98 | 0.86 |
| riding_along | 0.91 | 0.95 | 0.81 |
| slow_drip | 0.98 | 0.99 | 0.81 |
| sweep_dropper | 0.37 | 0.79 | 0.94 |
| trusted_tools | 0.58 | 0.62 | 0.85 |

**This is the number that matters, and it is the weak one.**
- Families that look like heavy or odd use carry over: repeated asking, slow
  periodic reads, requests piggybacking on a legitimate one.
- Families that look like a normal program doing a normal thing mostly do
  not: code inside a trusted program, a renamed binary.

**Things tried on validation**, on an earlier draw of the data (mean over the 8 left-out families, first
request / first three):

| Variant | First request | First three |
| :--- | ---: | ---: |
| Plain | 0.51 | 0.66 |
| Program and file names hidden | 0.56 | 0.72 |
| Field dropout 0.2 (chosen) | 0.56 | 0.74 |

### On the dongle

- **Integer vs float.** On validation, the 8-bit integer model and the float
  model agree on 99.99% of warnings. The AUC is 0.99994 for both.
- **Rust vs Python.** `fanguard-dongle-core` (`src/model/`) computes the same
  40 fields and the same integer score as Python, bit for bit, on 244
  requests from two fresh hosts (`model/vectors.txt`). The whole crate's tests
  pass (46) in the pinned Rust container (`rust-test.sh`).
- **Time.** The inner loop compiles to 7 RISC-V instructions per
  multiply-add, so about 0.65 s per request is estimated at 350 MHz. Not
  measured: see `BUDGET.md`.

### How to reproduce

```sh
python3 -m venv .venv && .venv/bin/pip install torch numpy
./final.sh            # data, final model, 8 leave-one-out runs, export, Rust check, test split
```

It takes about 45 minutes on an M-series Mac.

## What this does not show yet

- **Who wrote the attacks.** One person wrote both the world and the attacks,
  so the results measure what that person imagined. The test against families
  written by someone else is waiting for that author:
  `../reports/heldout-handoff.md` in the research repo is the brief.
- **Hardware.** Nothing ran on a board. The time per request is worked out
  from the compiled inner loop (`BUDGET.md`).
- **Integration.** The daemon does not send the v4 request yet, and the
  firmware does not call the model.
