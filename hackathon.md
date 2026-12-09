# Fanguard: a hardware button between malware and your keys

Dabao hackathon 2026 · Guillaume, Amin and Sina ·
<https://github.com/gballet/dabao-fanguard> (MIT)

A Dabao board as a hardware approval button for your secret files. On Linux,
opening a watched file (an SSH key, a wallet keystore, a deployment token) is
held by the kernel until the board's button is held down for 2 seconds. The
board shows which file is asked for on its own screen, and signs the approval
with a key that never leaves the chip.

## Demo

A video of the demo can be found [here](https://drive.google.com/file/d/164i9Q0zszeqQkf5JvcjpVmRutGBDGJiO/view?usp=sharing)

## The problem

Any program you run can read your keys: `~/.ssh/id_ed25519`,
`~/.aws/credentials`, `~/.config/gh/hosts.yml`. Unix permissions protect a
user's files from other users, not from the user's own programs.

That is how the largest recent thefts in crypto began. Binance lost about
$6.3 billion on 29 October 2026. The way in was a fake job interview: an
engineer ran a "coding assignment" that carried malware. From his computer
the attackers reached two colleagues' and took credentials and a container
deployment token, which opened the wallet signing service
([BleepingComputer](https://www.bleepingcomputer.com/news/security/binance-says-fake-job-interview-led-to-63-billion-crypto-heist/),
from Binance's incident report). The same playbook, a malicious package in
an interview task that collects credential files, is documented across North
Korean campaigns.

Malware is not the only program that reads too much. An AI coding agent runs
with its user's permissions, and whatever it reads goes to its provider as
part of the conversation. An agent that opens `~/.aws/credentials` while
looking around a project has sent it off the computer, with no attacker
involved. Fanguard handles both the same way: the open waits for the button,
whichever program asks. Our demo follows the first case, the
credential-stealing attack.

Either program has to read those files before anything can leave the
computer. That read is where Fanguard stands.

## What it does

- **Access control per file, not per user.** Each open of a watched file
  needs an approval, whichever program asks, root included. Without the
  dongle plugged in, every access is denied.
- **The user is told.** A dialog on the desktop names the program, the file
  and its profile. It can deny, never allow.
- **The user sees what they sign.** The dongle's screen shows the key that
  will sign and the path of the file, out of reach of the computer's
  programs, and the signature covers that path: it allows the file that was
  on the screen and no other. A YubiKey's touch confirms "something"; it has
  no screen to say what.
- **One press, one access.** Holding the button for 2 seconds signs one
  request; a tap denies it. Malware cannot press a button.

| What it stops | What it does not |
| :--- | :--- |
| Malware reading a watched file: every read waits for a 2-second press on the dongle. | The infection itself. The malware still runs; it just cannot read the watched files. |

## Architecture

```mermaid
sequenceDiagram
    participant P as Any process
    participant K as Linux kernel, fanotify
    participant D as fanguard daemon, root
    participant A as Dialog, user's desktop
    participant H as Dabao dongle, Xous app
    P->>K: open ~/.ssh/id_ed25519
    K->>D: permission event, the open waits
    D->>A: show the request, can only deny
    D->>H: SIGN profile, SHA-256 of the request, path
    H->>H: screen shows key and path, waits for the button
    H-->>D: held 2 s, Ed25519 signature over hash and path. Tap, DENY
    D->>D: verify under the enrolled public key
    D->>K: allow or deny
    K-->>P: the file, or EPERM
```

Software:

- **Linux fanotify** holds each open of a watched file until fanguard
  answers.
- **Daemon in C and Zig** (`src/`): C runs the event loop; Zig parses
  everything that comes from outside (`/proc`, the kernel, the dongle) on
  bounds-checked slices. It follows watched files through links and renames,
  and refuses to start if anything it trusts could be changed by another
  user.
- **Rust on Xous** (`dongle/`): the dongle app. `fanguard-dongle-core` holds
  the protocol, the button logic, the signature and the screen, with no
  hardware in it; `fanguard-dongle` connects it to USB serial, a GPIO, I2C,
  the key store and the TRNG.
- **Installer**: sets fanguard up as a systemd service and finds the key
  files to protect.

Hardware:

- **Dabao board**: runs the dongle app and holds the keys, one Ed25519 key
  per profile (`personal`, `work`), made on the chip from its TRNG at first
  boot. The computer only ever holds the public halves.
- **A button** (PB1 to GND): the only way to allow.
- **A screen** (SSD1306 OLED on I2C): shows the file and the key.

## Why fanotify

We looked at four other ways to guard a file: TOMOYO, AppArmor, Landlock and
BPF LSM. All four are Linux security modules and all four are better than
fanotify: they decide inside the kernel, they see more than opens, and they
do not depend on a daemon in user space that must stay alive to answer. Each
had something that ruled it out for a hackathon demo:

| Option | Why it is better | Why we did not pick it |
| :--- | :--- | :--- |
| TOMOYO | Access control by path, in the kernel, with a policy per program and the chain of programs that started it. It can hold a request its policy does not allow and ask a supervisor in user space to decide (`tomoyo-queryd`): the kernel half of Fanguard, already written. | Many distribution kernels are built without it. Using it means recompiling the kernel and changing the boot parameters. |
| AppArmor | A profile per program, enforced in the kernel, covering files, network and capabilities. On by default in Ubuntu, Debian and SUSE. | Profiles are fixed allow and deny rules: upstream has no way to hold an open and ask. Absent from the distributions that use SELinux instead, such as Fedora and RHEL. |
| Landlock | A process restricts itself and everything it starts, without root, and cannot undo it. The natural way to box in one known program, an AI agent for instance, down to the TCP ports it may connect to. | The program's launcher has to opt in: it does nothing against a program started outside the sandbox, which is what malware is. Rules are fixed when the sandbox is made; it cannot ask either. |
| BPF LSM | A program of our own on any security hook: it checks the kernel's own view of the process and the file, where fanguard reads the process back from `/proc`, and it checks more than opens. | Needs a kernel built with `CONFIG_BPF_LSM` and `bpf` in the `lsm=` boot parameter, which not every distribution sets. A BPF program cannot wait 2 seconds for a button: the open would have to fail and be tried again after the approval. |

Fanotify is weaker but it is there: its permission events are in the kernel
of every Linux distribution, with nothing to recompile and no boot parameter
to change, so the demo runs on any Linux laptop. That makes it the right
choice for a prototype. A commercial product would be built on TOMOYO.

## What is in the package

- The daemon, its installer, and a udev rule that makes the dongle root's
  alone.
- The dongle firmware, built in a container that anyone can run: every input is
  pinned and the compile runs with the network off.
- A driver for the SSD1306 OLED over I2C, and a software model of that
  controller, so the screen code runs and is tested without a board.
- A dongle simulator that runs the firmware's own protocol, button, signing
  and screen code on Linux and Windows.
- A fix for an I2C wait in xous-core that hung the board for good when the
  display's bus was disturbed (`dongle/xous-core.patch`).
- A test attack, `demo/npm-credential-hook`: an npm `prepare` hook that
  collects credential files the way the fake-interview campaigns do. With
  fanguard watching, each read stops at the dongle and the hook gets
  `EPERM`.
- Tests: unit tests on both sides and two end-to-end suites that run the
  real daemon against the simulator.

## How it meets the brief

| Criterion | |
| :--- | :--- |
| Works | Runs on the board: `npm install` in the demo raises one request per credential file; the button allows or denies each. |
| New | A signer with a clear-signing screen that guards files rather than transactions, on a chip whose design can be inspected. |
| Open | MIT; firmware, daemon, simulator and tests published; the firmware builds from pinned inputs with one command. |
| Uses the silicon | Xous and the MMU, TRNG, key store, USB, I2C. |

It follows two of the suggested directions. **An app that needs the MMU:**
the dongle is a Xous process of its own that reaches the key store, the
TRNG, USB and I2C only through messages to their services. **A signer you
can inspect:** keys made and held on open RTL, with a display that says what
is being signed. It does not use the BIO or the crypto accelerators yet:
Ed25519 runs in software.

## Limits today

- It protects the files it is told to watch, and nothing else.
- It does not stop the infection: the malware runs, and can access non-watched files
- The dongle signs the path it shows, but that this is the file being opened
  is the daemon's word. The daemon runs as root; Fanguard does not defend
  against root.
- Every open takes a press, and one `ssh` or `git push` can open several
  files.
- Linux only.

## What comes next

- Enforcement in the kernel: TOMOYO in place of fanotify.
- Any file stored encrypted on the computer, opened only with the dongle.
- macOS, through Apple's Endpoint Security framework; then other systems.
- A recovery system for when the dongle is lost or broken.
- Fewer presses: one approval for the opens that belong together.
- Profiles defined by the user; today two are built into the firmware.
- Post-quantum signatures.
- Upstream the screen driver, the simulator and the I2C fix in Xous.
