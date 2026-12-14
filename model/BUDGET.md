# What the dongle can spend on the model

These are upper bounds worked out from the dongle's own load. None of it is
measured on a board yet: the board is away. Each number says where it comes
from, and which part is an estimate.

## Time per request: at most 1.5 s, about 52 million multiply-adds

- **The bound.** A warning works by asking for a longer press. So the score
  must be known before the shortest approving press could end.
  - A press must start after the request arrives (`fanguard-dongle-core`, `lib.rs`).
  - It must last `APPROVE_PRESS_MS` = 2000 ms.
  - So nothing can be approved earlier than 2 s after the `SIGN` line arrives.
- **Margin.** 0.5 s for the rest of the dongle's work in that time:
  - reading the request;
  - the 30 ms debounce;
  - drawing the screen;
  - the 10 ms button sampling, which must keep running while the model
    computes. The model runs in its own thread, with preemption on, which
    Xous leaves off by default.

  That leaves **1.5 s**, or about 525 million cycles at 350 MHz.
- **Cycles per multiply-add: an estimate from the machine code.** The core is a VexRiscv RV32IMAC:
  - no SIMD and no floating point;
  - the network's inner loop (`dot` in `src/model/net.rs`), compiled for
    `riscv32imac-unknown-none-elf` at `-O3` with the project's pinned Rust,
    is **7 instructions per multiply-add**: two byte loads, a multiply, an
    add, two pointer increments and a branch;
  - with a load-use stall and a taken branch on VexRiscv, take about 10 cycles;
  - weights are executed in place from RRAM through the cache, at a read
    speed nobody has published.

  At 10 cycles per multiply-add, 1.5 s is **about 52 million**.
- **Later.** Packing four weights per 32-bit load would cut the loads.
  The four 700 MHz BIO cores are not counted.
- **What the first network uses.** 22.8 million multiply-adds per request,
  about 44% of the bound: about **0.65 s** at 10 cycles each. Unrolling with
  32-bit loads (4 weights per load) should bring the loop to 3 or 4 cycles,
  about 0.25 s. Measured on the board: not yet.

- **If post-quantum signing lands (gballet/dabao-fanguard#47, not merged).**
  The CPU is shared:
  - SLH-DSA signing starts when the request arrives, on its own thread, and
    takes 2.23 s of CPU, measured on a Dabao.
  - The approval already waits 0.2 s for it after a 2 s press.
  - With both on one core, the model's time adds about one for one to that
    wait: about 0.65 s more today, about 0.25 s with the faster loop.
  - The warning still comes in time, because the model runs first. Its
    thread gets the higher priority, and the signer only gets the rest.

  The way out is the chip's SHA-256 hardware for the signer, which #47
  names as the next step. It would free most of those 2.23 s.

  It re-reads the whole window of 64 requests for every new one. The
  network could keep state and compute only the new column, but then every
  earlier request would be read without knowing about the newest. Spending
  the time on re-reading is the point of having it.

## Weights: at most 512 KiB, in the app's RRAM partition

- **The app partition.** It runs from `0x602F_FD00` to `0x603D_A000`, which is
  893,696 bytes (`docs/ecosystem/software-and-tooling.md` in the research
  repository, from the Baochip memory map).
- **Today's firmware.** The app image takes 246,528 bytes, counted from the
  UF2 payload of a dongle build of 27 November with the screen driver.
- **Free.** About 632 KiB. Keep about 100 KiB for the model's code and for
  future firmware growth, so up to **512 KiB of weights**.
- **What the first network uses.** About 440 KiB: 433k 8-bit weights, plus
  biases and multipliers.
- **More room.** The kernel partition has about 1.2 MiB unused. Putting the
  firmware there as a service is possible but untested.

## RAM: at most 512 KiB

- **Available.** Dabao has 2 MiB of SRAM. A Baosec snapshot suggests about
  1.4 to 1.5 MiB is left for apps (an estimate; Dabao itself is unmeasured).
  Taking a third of that leaves the rest of the firmware, USB and the
  services alone.
- **What the first version uses.** About 290 KiB:

  | | Size |
  | :--- | :--- |
  | Memory tables: four tables of 2048 entries, about 25 bytes each | 205 KiB |
  | Window: 64 x 40 int32 | 10 KiB |
  | Activations | 55 KiB |
  | History of the last 63 requests | 13 KiB |

  The tables can shrink later: 16-bit counts, and times in seconds.

  Post-quantum signing (#47) adds a 256 KiB stack for its thread (73 KiB
  used) and up to 140 KB of heap per approval. Together with the model,
  that is about 690 KB, well under the estimated 1.4 MiB free.

## Storage across power cycles: none

The model's memory is lost when the dongle loses power, by design:
- the persistent storage is 48 KiB, shared with the keys;
- RRAM wears out after about 10,000 writes.

The synthetic world power-cycles the dongle on half of all nights, so the
model is trained and judged with that loss.
