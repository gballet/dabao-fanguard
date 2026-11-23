# dabao-fanguard

`dabao-fanguard` asks for approval whenever a watched file is opened or
executed: with a Continue/Deny dialog, or with the press of a button on a
hardware dongle. It uses fanotify permission events, so it runs on Linux, as
root.

The event loop and system calls are in C (`src/daemon.c`). The command line
and every string that comes from outside (`/proc`, `readlink()`, kernel event
records, the dongle) are parsed in Zig on bounds-checked slices
(`src/args.zig`, `src/text.zig`, `src/dongle.zig`); `src/fanguard.h` is the
interface between the two.

## Build

```sh
zig build -Drelease
```

`-Drelease` builds in ReleaseSafe mode, which keeps Zig's bounds checks. The
executable is written to `zig-out/bin/dabao-fanguard`.

## Run

Install the dialog approver at its default path, then watch a folder:

```sh
sudo install -D -m 755 approver.sh /usr/local/lib/fanguard/approve-dialog.sh
sudo zig-out/bin/dabao-fanguard --user "$USER" ~/.ssh
```

The daemon runs in the foreground until it receives `SIGINT` or `SIGTERM`.
See `--help` for the options.

## Dongle

The dongle is a [Dabao](https://baochip.com/) board running a small
[Xous](https://github.com/betrusted-io/xous-core/) app (`dongle/`). For every
request the daemon sends it the SHA-256 of the request; when its button is
pressed, the dongle signs that hash with an Ed25519 key that it generated
itself. The daemon allows the access only if the signature verifies under the
enrolled public key. The dialog still appears, to say what is being asked,
but it can only deny.

**Build the firmware.** Rust runs only inside a container, with the network
off while compiling; the base image, xous-core, the Xous standard library
and every crate are pinned (`dongle/Containerfile`):

```sh
dongle/build.sh        # needs podman; writes dongle/out/
```

**Flash it.** Hold PROG (the button next to the USB connector) while plugging
the board in, then:

```sh
dongle/flash.sh        # copies loader.uf2, xous.uf2 and apps.uf2
```

and press PROG once more. The firmware is signed with Xous's public developer
key, which puts the chip in developer mode.

**Wire the button.** A push button between PB1 (header pin 29) and GND (header
pin 28, right next to it). Without a button, touch the two pins together with
a paperclip: that is a press.

**Set up the host**, once:

```sh
sudo install -m 644 dongle/70-fanguard-dongle.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
sudo mkdir -p /etc/fanguard
sudo zig-out/bin/dabao-fanguard --dongle /dev/fanguard-dongle --enroll
```

`--enroll` asks for a button press and stores the dongle's public key in
`/etc/fanguard/dongle.pub`.

**Run:**

```sh
sudo zig-out/bin/dabao-fanguard --dongle /dev/fanguard-dongle --user "$USER" ~/.ssh
```

What a press proves, and what it does not:

- The dongle has no display. The user learns which file is asked for from
  the dialog on the host, and a program running as the same user could cover
  or imitate that dialog. A press says "someone pressed for the request that
  was pending", as with other touch-to-confirm keys.
- The press must start after the request arrived, and one press allows one
  access.
- In developer mode, any firmware flashed onto the board can read the key.
  Flashing needs the bootloader; by default a Dabao waits in the bootloader
  each time it is plugged in, until PROG is pressed. Typing `bootwait disable`
  on the bootloader's serial console makes it start the firmware directly, so
  that flashing needs PROG held down while plugging in.

## Test

```sh
zig build test
```

runs the unit tests. `tests/gate-test.sh` and `tests/dongle-test.sh` check the
daemon end to end; they need root and a throwaway VM, see the comments at
their top. `tests/dongle-test.sh` uses the dongle simulator, which
`dongle/build.sh` builds from the same code as the firmware (protocol, button
logic, signature); only the code that touches the board's hardware is not
covered by it.
