# dabao-fanguard

`dabao-fanguard` asks for approval whenever a watched file is opened or
executed, and only the button of a hardware dongle can give it: a dialog
shows what is asked for, but can only deny. It runs as root: on Linux, with
fanotify permission events; on macOS, with Endpoint Security, in a first
version that has not run on a Mac yet (see [macOS](#macos)).

The event loop is in C (`src/daemon.c`), and so is what it asks of each
system (`src/linux.c`, `src/macos.c`). The command line, the configuration
file and every string that comes from outside (`/proc`, `readlink()`, kernel
event records, the dongle) are parsed in Zig on bounds-checked slices
(`src/args.zig`, `src/config.zig`, `src/text.zig`, `src/dongle.zig`,
`src/paths.zig`); `src/fanguard.h` is the interface between the two.

## Build

```sh
zig build -Drelease
```

It needs Zig 0.16. `-Drelease` builds in ReleaseSafe mode, which keeps Zig's
bounds checks. The executable is written to `zig-out/bin/dabao-fanguard`.

What follows is written for Linux; [macOS](#macos) says what is different on
a Mac.

## Run

fanguard needs the dongle: without one, nothing could ever be approved, so
it does not start. Set the dongle up first (see [Dongle](#dongle)), then
install fanguard and the dialog approver and watch a folder:

```sh
sudo install -D -m 755 zig-out/bin/dabao-fanguard /usr/local/sbin/dabao-fanguard
sudo install -D -m 755 approver.sh /usr/local/lib/fanguard/approve-dialog.sh
sudo dabao-fanguard --dongle /dev/fanguard-dongle --user "$USER" ~/.ssh
```

fanguard refuses to start from `zig-out/` in your home folder: see
[Self-protection](#self-protection).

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

### As a service

`install.sh` installs fanguard as a systemd service that starts at boot,
before anyone can log in:

```sh
sudo ./install.sh ~/.ssh/id_ed25519
```

It builds fanguard first (`zig build -Drelease`), as the user who owns the
checkout, so that the build does not run as root or leave files in the
checkout that only root can remove. It looks for `zig` on root's `PATH`, then
on that user's (from their login shell, since `sudo` resets `PATH`). If it
finds none, it installs `zig-out/bin/dabao-fanguard` as it was last built.
`FANGUARD_BIN=FILE` installs FILE instead, without building.

The user who sees the requests is the one who ran `sudo`, or the one given
with `--user USER`; only the dongle approves. It installs the daemon in
`/usr/local/sbin` (as in [Run](#run)), the dialog approver in
`/usr/local/lib/fanguard`, the dongle's udev rule and the service
`dabao-fanguard`, and writes the paths given to
`/etc/fanguard/protected.json` (see [Configuration](#configuration)). If that
file is already there, it is kept as it is: give no path, and edit the file
instead. It then enrols every profile of the configuration that has no key
yet, with the button held down for 2 seconds each (see [Dongle](#dongle)). If
the dongle is not plugged in, the service is enabled but not started.

With no path, no configuration yet and a terminal, the installer asks in the
console: in `whiptail` or `dialog` if one is installed, or else with plain
prompts. It asks whose desktop shows the requests, with the same user filled
in (or, if there is none, a list of the people's accounts to pick from), then
looks in that user's home for files known to hold secrets and lets you tick
the ones to protect. It shows the choice and the user, and asks before
writing it, all in profile `personal`.

```sh
sudo ./install.sh
```

It looks for known names only, and reads a file only to tell an SSH private
key from other files in `~/.ssh`, or whether a config file holds a token at
all. Ticked at first:

- SSH private keys in `~/.ssh`, and GnuPG private keys;
- `~/.config/gh/hosts.yml` (if it holds a token), `~/.git-credentials`,
  `~/.netrc`, `~/.pypirc` (if it holds a password);
- `~/.aws/credentials` and the Google Cloud credentials in `~/.config/gcloud`;
- Ethereum keystores (geth, Foundry), Bitcoin, Electrum and Solana wallets.

Offered but not ticked, as they are mostly settings read by every run of their
tool: `~/.kube/config`, and `~/.docker/config.json` and `~/.npmrc` if they
hold a login or token. Never offered: folders, `authorized_keys` (protecting
it blocks ssh logins), `known_hosts`, `config`, public keys and symbolic
links.

After editing the configuration: `sudo systemctl restart dabao-fanguard`. The
log: `journalctl -u dabao-fanguard`. `sudo ./install.sh --uninstall` removes
all of it but `/etc/fanguard`.

Protect key files rather than whole folders like `~/.ssh`: every file opened
in a watched folder needs an approval, and one `ssh` or `git push` opens
several of them.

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
sudo dabao-fanguard --user "$USER"
```

`/etc/fanguard/protected.json` is read when no path is given on the command
line; `--config FILE` names another file, and its paths are added to those on
the command line. The file must belong to root and be writable only by root,
since whoever can edit it can take a file off the list. It is read once, at
startup: restart the daemon after changing it.

A profile is a name for a group of files. Every request says which profile
its file belongs to, and the dialog shows it. Each profile also has a key of
its own on the dongle; see [Profiles](#profiles).

## Dongle

The dongle is a [Dabao](https://baochip.com/) board running a small
[Xous](https://github.com/betrusted-io/xous-core/) app (`dongle/`). For every
request the daemon sends it the SHA-256 of the request, the path of the file
and the name of the file's profile. The button answers:

- **held down for 2 seconds, it approves**: the dongle signs that hash and
  that path twice, with the Ed25519 key and with the SLH-DSA-SHA2-128f key
  it holds for that profile;
- **pressed briefly, it denies**, at once.

Two kinds of request get a warning on the dongle's screen, and take **5
seconds** to approve:

- `MANY FILES ASKED`: the third different file, and any after it, of requests
  that follow each other with less than 10 seconds in between, as from a
  program that collects credentials;
- `DENIED BEFORE`: a file that you denied with the button in the last minute.

The dongle works this out itself from the paths it is sent. On a dongle
without a screen, hold the button for 5 seconds each time: it signs as soon
as the time is up, and holding on does no harm.

The dongle generated its keys itself. The daemon allows the access only if
both signatures verify under the public keys enrolled for the file's
profile. SLH-DSA (FIPS 205) is a hash-based, post-quantum scheme: an
approval stays unforgeable even if Ed25519 is broken, and Ed25519 still
holds if the newer code has a flaw. Its signatures are 17,088 bytes; the
dongle starts making one as soon as a request arrives, while the button is
held, and sends it only once the button approves.
Nothing else can allow it: the dialog appears, to say what is being asked,
but it can only deny, and without the dongle plugged in every access is
denied.

The enrolled public keys are kept in `/etc/fanguard/PROFILE.pub`, one per
profile (see [Set up the host](#4-set-up-the-host)). Each time the daemon
opens the dongle, at startup or when it is plugged back in, it asks the
dongle for its key of each profile and compares it with the enrolled one. A
dongle that is not the enrolled one is refused right away, and the log says
so; every access is then denied, as without a dongle. Its signatures would
not verify anyway.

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


xous-core is built as pinned but for `dongle/xous-core.patch`: it adds the
dongle's two crates to the workspace and to `Cargo.lock` (with `slh-dsa`
0.2.0 from crates.io, the one crate they need that xous-core does not have),
and bounds the waits of the I2C driver.
As pinned, these never end if the display's bus is disturbed in the middle
of a transfer (touching its pins does it), and the dongle hung for good.
With the patch the transfer fails after half a second at most, and the
dongle sets the display up again a second later.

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
`dongle/Containerfile` changes; they must come from the same build. Flash
again after updating fanguard, too: a firmware older than the daemon may not
know what the daemon sends it. One from before the path was shown on the
screen takes no request: each is denied when its time is up, and fanguard's
log says that the dongle did not take a command. One from before the path
was signed answers, but its signatures are refused. If
the dongle does not show up, the firmware's log is on the board's serial pins
(PB14 sends, PB13 receives; 3.3 V, 1000000 baud). To go back to the stock
firmware, flash the images from
<https://ci.betrusted.io/releases/latest/baochip/> the same way.

### 3. Wire the button and the screen

A push button between PB1 (header pin 29) and GND (header pin 28, right next
to it). Without a button, touch the two pins together with a paperclip: that
is a press, for as long as they touch. Contact that drops out for less than
30 ms does not end it.

The screen is optional: an SSD1306 OLED module, 128x64, at I2C address 0x3C
on I2C bus 0: its GND to GND (header pin 25), VCC to 3V3 (pin 36), SCL to
PB11 (pin 27) and SDA to PB12 (pin 26). The board has no pull-ups on PB11 and
PB12; the module's own hold the bus up. It shows "fanguard ready" for a few
seconds when the dongle starts. While a request waits, it names the profile
whose key would sign, the path of the file and what the button does, with a
bar that fills while the button is held down; then it says how the request
ended. Otherwise it is off. A path longer than the 21 characters that fit
runs through the screen like a ticker, from its start to its end and round
again; of a path longer than 200 bytes, only the end is shown, after "...".
The dongle simulator shows the same screen in a file (see
`dongle/fanguard-dongle-core/src/bin/fanguard-dongle-sim.rs`).

### 4. Set up the host

Once:

```sh
sudo install -m 644 dongle/70-fanguard-dongle.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
sudo mkdir -p /etc/fanguard
sudo dabao-fanguard --dongle /dev/fanguard-dongle --enroll personal
sudo dabao-fanguard --dongle /dev/fanguard-dongle --enroll work
```

The udev rule makes the dongle's serial port root-only, keeps ModemManager
away from it and names it `/dev/fanguard-dongle`. `--enroll PROFILE` stores
the public half of the dongle's key for that profile in
`/etc/fanguard/PROFILE.pub` (the Ed25519 key and the SLH-DSA key, 64 bytes
as hex), after the button has been held down for 2 seconds to confirm. Keys
enrolled before SLH-DSA, Ed25519 alone, must be enrolled again. Enrol every profile that the configuration names; the
dongle has keys for `personal` and `work`.

### 5. Run

```sh
sudo dabao-fanguard --dongle /dev/fanguard-dongle --user "$USER"
```

### Profiles

The dongle has one key per profile. The daemon names the profile of the file
when it asks for a signature, and the dongle signs with that profile's key
when its button is held down. The gesture is the same for every profile, and
there is nothing to switch.

- The dialog names the profile next to the file, so you can see whether a
  `personal` or a `work` file is being asked for before you answer.
- A signature made with one profile's key does not allow a file of another
  profile: the daemon checks it against the key enrolled for the file's own
  profile.
- A file belongs to the profile it was first watched in, wherever it is moved
  or linked afterwards. A file that ends up in the watched folders of two
  profiles needs the approval of both, one after the other.

### What the button proves, and what it does not

- With a screen, the dongle shows the path of the file as the daemon gave
  it, where no program of the user's can reach: the dongle's device is
  root's alone. Its signature covers that path, so it allows the file that
  was on the screen and no other. That this is the file being opened is
  still the daemon's word: the dongle sees a path and a hash, not the
  access. Without a screen, the user learns which file is
  asked for from the dialog on the host alone, and a program running as the
  same user could cover or imitate that dialog. Either way, approving says
  "someone held the button down for the request that was pending", as with
  other touch-to-confirm keys.
- Approving takes a deliberate 2 seconds, or 5 after a warning; a touch by
  accident, or a press let go sooner, denies.
- A warning is a hint from two fixed rules. That there is none does not mean
  that a request is safe: malware that waits between files gets no warning.
- The press must start after the request arrived: a button that is already
  down neither approves nor denies until it has been let go and pressed
  again.
- One press answers one request: approving allows one open of a file, or one
  run of a program (the few opens that make up running it count as one). The
  same process opening the same file again needs the button again. A denial
  is remembered for `--cache` seconds, for that process and file.
- The dialog program can deny but not allow, and it is itself refused every
  watched file. Neither it nor the dongle's device may be inside a watched
  folder.
- Without the dongle, nothing is allowed: fanguard does not start without
  `--dongle`, and while the dongle is unplugged every access is denied.
- In developer mode, any firmware flashed onto the board can read the keys.
  Flashing needs the bootloader; by default a Dabao waits in the bootloader
  each time it is plugged in, until PROG is pressed. Typing `bootwait disable`
  on the bootloader's serial console makes it start the firmware directly, so
  that flashing needs PROG held down while plugging in.
- The dongle signs with the key of whichever profile the computer names.
  With a screen, it shows that profile before you press; without one, it has
  no way to say which. Profiles tell you what is being asked; they do not
  limit what the button can allow.

### What an approval costs on the board

Measured on a Dabao, with the firmware built as above (xous-core as pinned,
SHA-256 in software) but for its `bench` feature
(`dongle/fanguard-dongle/src/bench.rs`): no screen, the keys of the
known-answer test, and a button taken to be held down from the moment a
request arrives, so that every request is approved. 60 approvals in a row
differed by 1 ms at most, but for the second line (2.235 to 2.246 s):

| | |
|---|---|
| Making the SLH-DSA signature | 2.23 s |
| From the request to the answer being ready | 2.24 s |
| Sending the answer, 56,096 bytes | 0.11 s |
| Stack of the signing thread, at most | 73,204 bytes, of 256 KiB |
| Heap, at most, on top of what the idle dongle has allocated | 139,893 bytes (142,137 for the first approval after a start) |
| Deriving the keys of both profiles, when the dongle starts | 0.23 s |

A press cannot approve sooner than 2.03 s after the request (30 ms for the
dongle to see the button up, then 2 s held down), so the signature is what
the answer waits for, for another 0.2 s. Through the daemon (in a VM, the
board's serial port passed on to it), opening a watched file took 2.38 s, and
so did enrolling a key. The heap figure counts a block that is resized as
the old and the new one together, so it is an upper bound.

To measure again:

```sh
dongle/build.sh bench              # writes dongle/out-bench/
dongle/flash.sh dongle/out-bench
dongle/bench.sh                    # 5 approvals; needs the serial port
```

`bench.sh` also checks that each answer is the known one, byte for byte. The
benchmark approves everything, with keys that anyone can read here: flash
`dongle/out` again afterwards. The dongle's own keys are still there, the
benchmark does not touch them.

## macOS

On a Mac fanguard is an
[Endpoint Security](https://developer.apple.com/documentation/endpointsecurity)
client: the kernel holds every open or exec of a watched file until the
daemon has answered, as fanotify does on Linux. The dongle, the profiles,
the configuration file and what the approver is given are the same. It needs
macOS 13 or later.

**It has not run on a Mac yet.** It was written on Linux. It compiles and
links against Apple's SDK, the code it shares with Linux passes the Linux
tests, and the list of watched paths has unit tests; the Endpoint Security
part itself (`src/macos.c`), the dialog and the installer's macOS half are
untested. Try it in a virtual machine first (see
[Trying it](#trying-it)).

### Build, sign, allow

On a Mac with the Xcode command line tools:

```sh
zig build -Drelease
```

From Linux, name a macOS SDK, 13 or later:

```sh
zig build -Drelease -Dtarget=aarch64-macos.13.0 -Dmacos-sdk=/path/to/MacOSX.sdk
```

macOS runs an Endpoint Security client only if its code signature carries the
entitlement `com.apple.developer.endpoint-security.client`
(`macos/fanguard.entitlements`). Apple grants it to a developer on request,
and then for an executable in an app bundle with a provisioning profile.
fanguard has neither yet, so for now it runs only with System Integrity
Protection off (`csrutil disable`, from Recovery), signed ad hoc:

```sh
codesign --force --sign - --entitlements macos/fanguard.entitlements zig-out/bin/dabao-fanguard
```

With SIP on, macOS kills an executable signed that way as it starts. SIP
guards the Mac against much more than fanguard does: do not turn it off on a
machine you rely on.

The executable also needs Full Disk Access: System Settings, Privacy &
Security, Full Disk Access (started from a terminal, it is the terminal that
needs it). Without it fanguard says so and exits.

### Install and run

```sh
sudo ./install.sh ~/.ssh/id_ed25519
```

installs fanguard as a launchd daemon that starts at boot, as on Linux (see
[As a service](#as-a-service)), with these differences. The daemon and the
approver go to `/Library/Fanguard`, not under `/usr/local`, which on a Mac is
often the user's to write (see [Self-protection](#self-protection)). The
installer signs the daemon as above, and stops if SIP is on. The dongle is
the USB serial device that is plugged in (`/dev/cu.usbmodem…`), or the one
named with `--dongle DEV`. The log is `/var/log/dabao-fanguard.log`; after
editing the configuration:
`sudo launchctl kickstart -k system/com.github.gballet.dabao-fanguard`. The
first start fails until the daemon has Full Disk Access: the installer says
so, and launchd keeps starting it until it has.

By hand:

```sh
sudo install -d -m 755 /Library/Fanguard /etc/fanguard
sudo install -m 755 zig-out/bin/dabao-fanguard /Library/Fanguard/dabao-fanguard
sudo install -m 755 macos/approver.sh /Library/Fanguard/approve-dialog.sh
sudo codesign --force --sign - --entitlements macos/fanguard.entitlements /Library/Fanguard/dabao-fanguard
sudo /Library/Fanguard/dabao-fanguard --dongle /dev/cu.usbmodem101 --enroll personal
sudo /Library/Fanguard/dabao-fanguard --dongle /dev/cu.usbmodem101 --user "$USER" ~/.ssh/id_ed25519
```

### What is different from Linux

- **Files are watched by path, not by file.** Endpoint Security selects the
  events it sends by path. fanguard names the watched paths and every folder
  on the way to them. When a watched file or folder is renamed, hard-linked
  or cloned, or a folder above it is renamed, the new path is watched before
  the change goes through; at most 1024 paths, and a rename that cannot be
  followed is refused. But a second name that a file had before fanguard
  started (a hard link made earlier) is not watched: fanguard warns about a
  listed file that has several names, and does not look inside listed
  folders for such files. Nor is a swap of two names followed
  (`renamex_np()` with `RENAME_SWAP`): Endpoint Security reports no event for
  it, so a user who swaps a watched file with one of their own can read it
  without a press. See "Limits today" in `hackathon.md`.
- **A listed path stays watched whatever file is there.** A program that
  saves by writing a new file and renaming it over the old one leaves the
  path protected; on Linux, a file listed by itself loses its mark that way
  (list its folder there).
- **macOS sets a time limit.** Every request has a deadline, and macOS kills
  a client that misses one. fanguard denies 5 seconds before it, whatever
  `--timeout` says, and the log says that the system would not wait. A
  request that waits behind another one has that much less time.
- **The approver runs as root**, with `--user` too: from a daemon, only root
  can put a dialog on a user's desktop. `macos/approver.sh` shows the dialog
  as the user, with `launchctl asuser` and `osascript`: to the user given
  with `--user` (it is in `$FANGUARD_USER`), or without it to whoever is
  logged in at the screen.
- **The dongle's device has no udev rule.** macOS lets anyone open a serial
  device when it appears. fanguard makes it root's alone (mode 0600, and
  exclusive use) each time it opens it. A program that had it open before
  that keeps it: it can get in the way, but what it has the dongle sign
  answers no request of fanguard's.
- **Some system programs are not asked about.** Endpoint Security leaves out,
  by default, the events of a list of Apple's own daemons, so that a client
  cannot lock the system up; fanguard keeps that list.

### Trying it

Endpoint Security exists only in the macOS kernel: Darling, which runs
macOS programs on Linux, has none, so the daemon cannot be tried there. A
macOS virtual machine on a Mac (UTM, Tart, Parallels) is the place for it:
SIP is then off in the guest only.

The dongle simulator stands in for the board there too. It is plain Rust
with one dependency, and builds on a Mac:

```sh
cd dongle/fanguard-dongle-core
cargo build --release --features sim --bin fanguard-dongle-sim
sudo cp target/release/fanguard-dongle-sim /Library/Fanguard/
sudo socat PTY,link=/var/root/fanguard-sim,raw,echo=0 \
    EXEC:"/Library/Fanguard/fanguard-dongle-sim /var/root/seed /var/root/button /var/root/screen" &
sudo /Library/Fanguard/dabao-fanguard --dongle /var/root/fanguard-sim --enroll personal
```

`echo 1 | sudo tee /var/root/button` holds the button down, `echo 0` lets it
go, and `sudo cat /var/root/screen` shows the dongle's screen. Give
`--dongle /var/root/fanguard-sim` to the daemon as well. `socat` comes from
Homebrew.

`tests/gate-test.sh` and `tests/dongle-test.sh` are written for Linux
(`setpriv`, `/proc`, GNU tools) and do not run on a Mac.

## Self-protection

Whoever can change the files fanguard trusts gets past it: an approver of
theirs runs their code at every request (as root without `--user`), a
dongle key of theirs lets their own dongle sign, and an executable of theirs
is what root starts next time, and a configuration file of theirs leaves out
what it likes. So fanguard refuses to start unless each of these is owned by
root and writable only by root:

- its own executable,
- the approver,
- the configuration file,
- each profile's dongle key and the dongle's device path,

and the same goes for every folder and symlink on the way to them (whoever
can write to a folder can swap the file inside it). A folder with the sticky
bit, such as `/tmp`, is fine as long as the entry in it is root's. The
dongle's device must also be readable and writable by root alone, as the udev
rule sets it up (on macOS, as fanguard itself sets it up when it opens the
device); it is checked again each time the dongle is plugged back in.

This protects fanguard from other users, including the user whose files it
watches. It does not protect it from root.

## Demonstrator

`demo/npm-credential-hook/` is a simulated DPRK-style npm credential
harvester, used to exercise the daemon rather than to ship anything. Its
`prepare` hook walks the bundled fake home, prints the name, size and SHA-256
of credential-shaped files, and contains no network code: nothing leaves the
machine. The real `$HOME` is opt-in. Run the safe demo, or watch `~/.ssh` and
opt in to the real home to see the daemon raise requests and the hook report
`<blocked: EPERM>` for every denial:

```sh
cd demo/npm-credential-hook
npm install                               # bundled fake home (pinned)
DABAO_DEMO_ALLOW_REAL_HOME=1 node scripts/credential-scan.js  # real home
```

See [`demo/npm-credential-hook/README.md`](demo/npm-credential-hook/README.md)
for the safe demo, the defence walkthrough, and the caveat that `npm init`
does not run lifecycle scripts; `npm install` does.

## Test

```sh
zig build test
```

runs the unit tests. `tests/gate-test.sh` and `tests/dongle-test.sh` check the
daemon end to end, on Linux; they need root and a throwaway VM, see the
comments at their top. Both use the dongle simulator, which
`dongle/build.sh` builds from the same code as the firmware (protocol, button
logic, signature); only the code that touches the board's hardware is not
covered by it. For macOS, see [Trying it](#trying-it).
