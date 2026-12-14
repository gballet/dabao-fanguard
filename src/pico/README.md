# pico

The face detector that `src/facecrop.c` finds a face with: [pico](https://github.com/nenadmarkus/pico)
by Nenad Markuš, "Object Detection with Pixel Intensity Comparisons Organized
in Decision Trees" ([arXiv:1305.4537](https://arxiv.org/abs/1305.4537)). MIT
licence, see `LICENSE`.

The files are those of its repository at commit
`6ed0feb156a66965b0383fa0e1f5cf2573239567`, unchanged:

| Here | There |
| :--- | :--- |
| `picornt.c`, `picornt.h` | `core/picornt.c`, `core/picornt.h`: the detector |
| `facefinder` | `core/facefinder`: its cascade for faces |
| `LICENSE` | `LICENSE` |

`facefinder` is built into `fanguard-facecam` (`src/facecam.zig`), and read
from this folder when the dongle's face model is made (`dongle/face-model`).
