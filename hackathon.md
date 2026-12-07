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

The malware has to read those files before it can use them. That read is
where Fanguard stands.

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

- Any file stored encrypted on the computer, opened only with the dongle.
- macOS, through Apple's Endpoint Security framework; then other systems.
- A recovery system for when the dongle is lost or broken.
- Fewer presses: one approval for the opens that belong together.
- Profiles defined by the user; today two are built into the firmware.
- Post-quantum signatures.
- Upstream the screen driver, the simulator and the I2C fix in Xous.
