# dabao-fanguard

`dabao-fanguard` asks for approval whenever a watched file is opened or
executed: with a Continue/Deny dialog, or with the press of a button on a
hardware dongle. It uses fanotify permission events, so it runs on Linux, as
root.

The event loop and system calls are in C (`src/daemon.c`). The command line,
the configuration file and every string that comes from outside (`/proc`,
`readlink()`, kernel event records, the dongle, the control socket) are
parsed in Zig on bounds-checked slices (`src/args.zig`, `src/config.zig`,
`src/text.zig`, `src/dongle.zig`, `src/control.zig`); `src/fanguard.h` is the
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

A path that cannot be watched, a misspelled one for instance, does not stop
the daemon: it protects the other paths, logs the one it cannot watch, and
has the approver warn the user with a list of what is left unprotected.
`approver.sh` sends a desktop notification for this (it needs `notify-send`)
to the user given with `--user`. If the daemon was started at boot, nobody is
logged in to see it, so the approver keeps trying until that user's desktop
session takes the notification. A program given with `--approver` is run for
this with `FANGUARD_APPROVAL=warning`; see `approver.sh`.

## Configuration

Instead of on the command line, the paths to watch can be listed in a file,
grouped into profiles:

```json
{
  "profiles": {
    "personal": { "paths": ["/home/me/.ssh", "/home/me/.config/gh/hosts.yml"] },
    "work": { "paths": ["/home/me/work/secrets"] }
  }
}
```

Each path is absolute and means what a path on the command line means: a
file, or a folder and the files directly inside it (with `--recursive`, its
subfolders too). A profile name is 1 to 16 of `a-z`, `0-9`, `-` and `_`;
there can be four profiles. Paths given on the command line belong to
profile `personal`.

A path that does not exist when the daemon starts is not protected, and is
not picked up later: the daemon warns about it, and has to be restarted once
the path exists. For a file that is created later, list the folder it will
be in.

```sh
sudo install -D -m 644 protected.json /etc/fanguard/protected.json
sudo zig-out/bin/dabao-fanguard --user "$USER"
```

`/etc/fanguard/protected.json` is read when no path is given on the command
line; `--config FILE` names another file, and its paths are added to those on
the command line. The file must belong to root and be writable only by root,
since whoever can edit it can take a file off the list. It is read once, at
startup: restart the daemon after changing it.

Without a dongle, profiles only label requests. With one, they separate
what a press of the button can allow; see [Profiles](#profiles).

## Dongle

The dongle is a [Dabao](https://baochip.com/) board running a small
[Xous](https://github.com/betrusted-io/xous-core/) app (`dongle/`). For every
request the daemon sends it the SHA-256 of the request; when its button is
pressed, the dongle signs that hash with an Ed25519 key that it generated
itself. The daemon allows the access only if the signature verifies under the
public key enrolled for the file's profile. The dialog still appears, to say
what is being asked, but it can only deny.

### 1. Build the firmware

Rust runs only inside a container, with the network off while compiling; the
base image, xous-core, the Xous standard library and every crate are pinned
(`dongle/Containerfile`). It needs podman (or docker, with
`CONTAINER=docker`):

```sh
dongle/build.sh
```

This writes `loader.uf2`, `xous.uf2` and `apps.uf2` (the Xous loader, the
kernel with its services, and the dongle app), their checksums, and the
dongle simulator used by the tests to `dongle/out/`.

### 2. Flash the board

Before the first time: the images are signed with Xous's public developer
key. A chip that runs such an image switches to developer mode and erases its
factory secrets, and it cannot be switched back. That is how a Dabao is meant
to be developed for, but it is a one-way step.

1. Put the board in its bootloader: hold PROG (the button nearest the USB
   connector; the other one is RESET) while plugging the board into the
   computer, then let go. A USB drive labelled `BAOCHIP` appears. A new Dabao
   waits in the bootloader each time it is plugged in, so the drive may
   appear without holding PROG.
2. Copy the firmware:

   ```sh
   dongle/flash.sh
   ```

   It checks the files against `SHA256SUMS`, waits for the `BAOCHIP` drive,
   mounts it if the desktop has not (that needs `udisksctl`), copies the
   three files and unmounts the drive. By hand, the same is: copy
   `dongle/out/*.uf2` onto the drive, then unmount it (or run `sync`) before
   going on, so that nothing is still being written.
3. Press PROG once. The drive disappears and the firmware starts.
4. Check that the dongle is there:

   ```sh
   ls /dev/serial/by-id/usb-Baochip_Dabao_*
   ```

   (`lsusb` shows it as `1d50:6197`.) The keys are generated on the first
   start; flashing again keeps them.

All three files are needed the first time, and whenever `XOUS_REV` in
`dongle/Containerfile` changes; they must come from the same build. If the
dongle does not show up, the firmware's log is on the board's serial pins
(PB14 sends, PB13 receives; 3.3 V, 1000000 baud). To go back to the stock
firmware, flash the images from
<https://ci.betrusted.io/releases/latest/baochip/> the same way.

### 3. Wire the button

A push button between PB1 (header pin 29) and GND (header pin 28, right next
to it). Without a button, touch the two pins together with a paperclip: that
is a press.

### 4. Set up the host

Once:

```sh
sudo install -m 644 dongle/70-fanguard-dongle.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
sudo mkdir -p /etc/fanguard
sudo zig-out/bin/dabao-fanguard --dongle /dev/fanguard-dongle --enroll personal
sudo zig-out/bin/dabao-fanguard --dongle /dev/fanguard-dongle --enroll work
```

The udev rule makes the dongle's serial port root-only, keeps ModemManager
away from it and names it `/dev/fanguard-dongle`. `--enroll PROFILE` stores
the public half of the dongle's key for that profile in
`/etc/fanguard/PROFILE.pub`. It asks for a long press (2 seconds) to activate
the profile and then a short one to confirm. Enrol every profile that the
configuration names; the dongle has keys for `personal` and `work`.

### 5. Run

```sh
sudo zig-out/bin/dabao-fanguard --dongle /dev/fanguard-dongle --user "$USER"
dabao-fanguard --switch personal    # then hold the dongle's button for 2 seconds
```

### Profiles

The dongle has one key per profile and at most one active profile, and only
the active profile's key signs. So while `personal` is active, no press can
allow a `work` file, and the other way round: what gets tricked out of you in
one setting cannot open the files of the other.

- No profile is active when the dongle is plugged in. Until one is, every
  request is denied.
- `dabao-fanguard --switch PROFILE`, run as root or as the user given with
  `--user`, asks the daemon to activate a profile. The dongle does it only
  after its button has been held down for 2 seconds. Approving an access is a
  short press, so one cannot be taken for the other; being asked to hold the
  button when you did not ask to switch means that something on the computer
  did.
- While it waits for the button to be held, the daemon answers no other
  request. So after a switch that was not completed, the next one is refused
  for twice as long as that one took.
- `dabao-fanguard --switch none` deactivates, with no press; it is for the
  same users. `dabao-fanguard --status`, for any user, says which profile is
  active.
- A request for a file of the profile that is not active is denied at once,
  and a notice says which profile it needs (at most one notice per 10
  seconds). If you did not open that file, something else tried to.
- A file belongs to the profile it was first watched in, wherever it is moved
  or linked afterwards. A file that ends up in the watched folders of two
  profiles needs both, so it cannot be opened until the daemon is restarted.

### What a press proves, and what it does not

- The dongle has no display. The user learns which file is asked for from
  the dialog on the host, and a program running as the same user could cover
  or imitate that dialog. A press says "someone pressed for the request that
  was pending", as with other touch-to-confirm keys.
- The press must start after the request arrived.
- One press allows one open of a file, or one run of a program (the few opens
  that make up running it count as one). The same process opening the same
  file again needs another press.
- The dialog program can deny but not allow, and it is itself refused every
  watched file. Neither it nor the dongle's device may be inside a watched
  folder.
- In developer mode, any firmware flashed onto the board can read the keys.
  Flashing needs the bootloader; by default a Dabao waits in the bootloader
  each time it is plugged in, until PROG is pressed. Typing `bootwait disable`
  on the bootloader's serial console makes it start the firmware directly, so
  that flashing needs PROG held down while plugging in.
- Which profile is active is shown by the computer, not by the dongle, which
  has no display or light. The long press is the part that cannot be faked.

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
