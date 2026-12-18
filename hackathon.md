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
- **The dongle warns of a credential sweep.** When several different files are
  asked for back to back, or one that was just denied, the dongle says so on
  its screen and takes a 5-second press instead of 2. It works this out on the
  board, from two fixed rules. A warning can only make approving harder.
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
    H-->>D: held 2 s, Ed25519 and SLH-DSA signatures over hash and path. Tap, DENY
    D->>D: verify both under the enrolled public keys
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

- **Dabao board**: runs the dongle app and holds the keys, an Ed25519 key
  and an SLH-DSA key per profile (`personal`, `work`), made on the chip from
  its TRNG at first boot. The computer only ever holds the public halves.
- **A button** (PB1 to GND): the only way to allow.
- **A screen** (SSD1306 OLED on I2C): shows the file and the key.

## Post-quantum signatures

Every approval is signed twice over the same message: with Ed25519, and with
SLH-DSA-SHA2-128f (FIPS 205), a hash-based scheme that a quantum computer
does not break. The daemon allows an access only if both signatures verify,
so a flaw in either scheme alone does not let a forged approval through. The
SLH-DSA signature is 17,088 bytes; the dongle starts making it when the
request arrives, on a thread of its own, while the button is being held, and
sends it only once the button approves. The daemon verifies it with its own
FIPS 205 verifier, written in Zig (`src/slh_dsa.zig`).

SLH-DSA signing runs on the Dabao. Measured on the board with the firmware's
benchmark build (`dongle/build.sh bench`, then `dongle/bench.sh`): 60
signatures in a row, which differed by 1 ms at most, each one compared byte
for byte with the known answer of the test vectors.

| On the board | |
| :--- | :--- |
| Making one SLH-DSA signature | 2.23 s |
| Stack of the signing thread, at most | 73,204 bytes, of 256 KiB |
| Heap, at most, on top of what the idle dongle has allocated | 139,893 bytes |
| Deriving the keys of both profiles, when the dongle starts | 0.23 s |
| Sending the answer to the computer, 56,096 bytes | 0.11 s |

Holding the button to approve takes 2 seconds, and the signature is made
meanwhile: it is ready 0.2 s after the press has approved.

## Why fanotify

A Linux security module would be stronger: it decides inside the kernel, sees
more than opens, and needs no daemon that must stay alive to answer. Each one
we looked at had something that ruled it out for now:

| Option | Why not |
| :--- | :--- |
| TOMOYO | Many distribution kernels are built without it, though it can hold a request and ask a program in user space. |
| AppArmor | Not on every distribution, and it cannot hold an open to ask. |
| Landlock | Only boxes in programs started inside it, and malware is not. |
| BPF LSM | Not turned on in every distribution's kernel, and it cannot wait for a button. |

Fanotify permission events are in the kernel of every Linux distribution, so
the demo runs on any Linux laptop with nothing to recompile.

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
Ed25519 and the SHA-256 of SLH-DSA run in software.

## How fanguard protects against attacks

Each attack below was run in a VM against the current code, with the dongle
simulator and nobody pressing the button.

- **Flooding the kernel's queue.** The kernel lets a permission event through
  once its queue holds 16384 events. Fanguard asks for a queue with no limit,
  so no open is let through: with fanguard running or frozen, none of 20000
  opens read the file. A listener with the normal queue let the 3616 opens
  past the limit through. When the kernel cannot pass an open to fanguard, it
  refuses it. A flood does lock the owner out until it is over.
- **Renaming the file, or linking to it.** The watch is on the file, not on
  its name. A rename is not an open and goes through, but reading the file at
  its new path asks the dongle, and so does reading it through a hard link or
  copying it.
- **Deleting the file.** Fanguard cannot refuse a delete: fanotify does not
  hold one. Deleting destroys the file but does not reveal it.
- **Bind mounts.** A bind mount opens the same file, so a read through it asks
  the dongle, whether root mounts it or a user mounts it in a user namespace.
- **FUSE and tmpfs.** A FUSE program has to open the real file itself, which
  asks the dongle (tested with bindfs). Files on tmpfs are watched like any
  other; our tests run on it.
- **Overlayfs.** On Linux 6.12 (Debian 13), a read through an overlay asks the
  dongle. On Linux 6.1 (Debian 12), any user can mount an overlay over a
  watched folder in a user namespace and read through it without a press.
  The owner can close this by turning off user namespaces for users other
  than root: `sysctl kernel.unprivileged_userns_clone=0` on Debian and
  Ubuntu, `user.max_user_namespaces=0` elsewhere. Both stopped the read on
  6.1, but they also break rootless containers and some browser sandboxes.
- **Stopping or killing fanguard.** A user cannot signal it; only root can
  stop it. When fanguard stops, for any reason, the kernel lets the opens
  still waiting go through. Fanguard does not defend against root.
- **Running the machine out of memory.** A user can fill memory through tmpfs
  (`/tmp` and `/dev/shm` on Debian 13), which no kill can free. The kernel's
  out-of-memory killer picks the largest process, and the user's processes
  can be made smaller than fanguard: it picked fanguard, and all 300 opens
  that were waiting read the file. The setting `OOMScoreAdjust=-1000`
  stops this (https://github.com/gballet/dabao-fanguard/pull/41): the
  kernel then never picks fanguard. With it, the kernel killed the user's processes
  instead and none of the opens read the file, also when fanguard's memory
  was capped. A user who never stops filling memory can still hang the
  machine, as on any Linux system where users can write to tmpfs.

## Limits today

- It protects the files it is told to watch, and nothing else.
- It does not stop the infection: the malware runs, and can access non-watched files
- The dongle signs the path it shows, but that this is the file being opened
  is the daemon's word. The daemon runs as root; Fanguard does not defend
  against root.
- The warning on the dongle is a hint: malware that waits 10 seconds between
  files gets none.
- Every open takes a press, and one `ssh` or `git push` can open several
  files.
- On older kernels (Linux 6.1 tested), an overlay in a user namespace gets
  around it unless user namespaces are turned off (above).
- A flood of opens locks the owner out until it is over, and a user who
  fills memory can hang the machine.
- macOS is less tested: the Endpoint Security version has run in a macOS VM
  only, not on a machine in use.
- On macOS, files are watched by path, and two files can swap names with no
  event. A user who knows about fanguard can swap a watched file with one of
  their own (`renamex_np()` with `RENAME_SWAP`) and read it under the other
  name without a press: Endpoint Security reports no event for the swap,
  so fanguard cannot follow it. This still stops malware that does not know
  fanguard is there, which reads the file at its usual path and has to ask.

## What comes next

- Enforcement in the kernel: TOMOYO in place of fanotify.
- Options to use encrypted files.
- macOS: try the Endpoint Security version on a Mac, and get it Apple's
  entitlement, so that it runs without turning System Integrity Protection
  off; then other systems.
- macOS: close the name swap by telling watched files by device and inode
  instead of by path. We tried this, and it stopped the swap. But macOS can
  select events only by path, so fanguard then has to see every open on the
  machine: opening 4,000 system files went from 0.44 s to 3.08 s, and a
  stalled fanguard would stall every open. To make this fast enough, the
  kernel has to skip the opens that cannot reach a watched file: folders on
  read-only system volumes muted, and answers for unwatched files cached.
- A recovery system for when the dongle is lost or broken.
- Fewer presses: one approval for the opens that belong together.
- Profiles defined by the user; today two are built into the firmware.
- Upstream the screen driver, the simulator and the I2C fix in Xous.
