# dabao-fanguard

`dabao-fanguard` asks for approval whenever a watched file is opened or
executed, and only the button of a hardware dongle can give it: a dialog
shows what is asked for, but can only deny. It uses fanotify permission
events, so it runs on Linux, as root.

The event loop and system calls are in C (`src/daemon.c`). The command line,
the configuration file and every string that comes from outside (`/proc`,
`readlink()`, kernel event records, the dongle) are parsed in Zig on
bounds-checked slices (`src/args.zig`, `src/config.zig`, `src/text.zig`,
`src/dongle.zig`); `src/fanguard.h` is the interface between the two.

## Build

```sh
zig build -Drelease
```

It needs Zig 0.16. `-Drelease` builds in ReleaseSafe mode, which keeps Zig's
bounds checks. The executable is written to `zig-out/bin/dabao-fanguard`,
and the camera helper of the [face check](#face-check) to
`zig-out/bin/fanguard-facecam`.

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
  that path with the Ed25519 key it holds for that profile;
- **pressed briefly, it denies**, at once.

The dongle generated its keys itself. The daemon allows the access only if
the signature verifies under the public key enrolled for the file's profile.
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
dongle simulator used by the tests to `dongle/out/`. The model of the
[face check](#face-check) is part of the dongle app; it is in the
repository as it was trained, and `dongle/face-model` is what trained it.

xous-core is built as pinned but for `dongle/xous-core.patch`: it adds the
dongle's two crates to the workspace, and bounds the waits of the I2C driver.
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
`/etc/fanguard/PROFILE.pub`, after the button has been held down for 2
seconds to confirm. Enrol every profile that the configuration names; the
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
- Approving takes a deliberate 2 seconds; a touch by accident, or a press
  let go sooner, denies.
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
- A dongle can be made to ask for a face as well as the button: see
  [Face check](#face-check), and what that does and does not prove.

## Face check

A dongle can ask for more than its button. Once a face is enrolled on it, it
approves a request only if its button has been held down **and** a picture
from the computer's camera shows that face. The comparison runs on the
dongle's chip, and the enrolled face stays there.

This is an experiment. It has run against the dongle simulator and the
kernel's test camera; the firmware with it builds for the board, but it has
not been run on a board yet, nor in front of a real camera. Read
[what it proves](#what-the-face-check-proves-and-what-it-does-not) before
relying on it for anything.

### How it works

- When a dongle with a face enrolled takes a request, it tells fanguard that
  it wants to see who is there. Fanguard then starts its camera helper,
  `fanguard-facecam`, on the camera given with `--camera`. For as long as
  the request waits, the helper takes pictures, finds the largest face in
  each and cuts it out as 64 x 64 pixels of grey, and fanguard sends that to
  the dongle. Without a face in front of the camera, nothing is sent.
- On the dongle, a small neural network turns the picture into 128 numbers
  and compares them with those of the enrolled face: 19 layers, 195,000
  weights of 8 bits each, 7.1 million multiplications a picture, 211 kB of
  the firmware. It computes in integers alone, as the chip has no floating
  point, on a thread of its own, so that the button is still sampled
  meanwhile.
- The dongle signs once the button has been held down for 2 seconds and a
  picture has shown the enrolled face, in either order: a picture counts for
  5 seconds, and a press waits 5 seconds for one. Its screen says "Look at
  the camera" until a picture has matched. A press that no such picture
  follows is denied, and fanguard's log says whether the camera saw another
  face or none. A short press denies, whatever the camera saw.
- The enrolled face is kept on the dongle, as those 128 numbers, in the
  chip's key slots; the computer keeps nothing of it. The dongle tells the
  computer whether a picture matched, not how nearly.

### Set up

Flash the firmware of this version (see [Dongle](#dongle)), and install the
camera helper where fanguard looks for it:

```sh
sudo install -D -m 755 zig-out/bin/fanguard-facecam /usr/local/lib/fanguard/fanguard-facecam
```

`sudo ./install.sh --camera /dev/video0 ...` does that, and has the service
use that camera. Then enrol your face:

```sh
sudo dabao-fanguard --dongle /dev/fanguard-dongle --camera /dev/video0 --face-enroll
```

Look at the camera. The dongle takes 5 pictures, and its screen counts them;
then hold its button down for 2 seconds. From then on the dongle asks for
that face, whoever asks it to sign, so fanguard has to run with `--camera`:

```sh
sudo dabao-fanguard --dongle /dev/fanguard-dongle --camera /dev/video0 --user "$USER" ~/.ssh
```

Without `--camera`, such a dongle approves nothing. Enrolling again replaces
the face. `--face-forget` (and the button held down) removes it, and the
button alone approves again:

```sh
sudo dabao-fanguard --dongle /dev/fanguard-dongle --face-forget
```

The camera must give uncompressed pictures (YUYV or the like, which most
webcams offer at 640 x 480); it is on only while a request waits. If the
dongle does not see you, look at what it is sent:

```sh
fanguard-facecam --frame /dev/video0 >shot.pgm   # what the camera sees
fanguard-facecam --still shot.pgm >face.gray     # the face cut out of it, or "no face found"
```

and at the firmware's log on the board's serial pins, which says how long
each picture took and how near it was to the enrolled face.

A template is that of the model that made it: after flashing a firmware
with another model, enrol the face again.

### The model

The network is a MobileNet-style stack of 3 x 3 convolutions over one
channel at a time and 1 x 1 convolutions across channels, small enough for
the chip: the app with it is 513 kB of the 893 kB that a Dabao has for one.
`dongle/face-model/make-model.sh` trains it, turns it into integers and
measures it, in a container; `dongle/fanguard-dongle-core/src/face.rs` runs
it, and the two agree to the bit on the test pictures.

It was trained to tell apart the 10,158 people of
[CelebA](https://mmlab.ie.cuhk.edu.hk/projects/CelebA.html), on the 184,171
of its pictures in which fanguard's own face finder (the
[pico](https://github.com/nenadmarkus/pico) detector, in `src/pico`) finds a
face, and measured on the 6000 pairs of pictures of
[LFW](https://vis-www.cs.umass.edu/lfw/), which it was not trained on. In
5492 of those pairs the finder found a face in both pictures. Of these, as
the dongle computes:

| Of the pairs of two different people, this share passes as one | Of the pairs of one person, this share passes | Threshold on the cosine |
| ---: | ---: | ---: |
| 5 % | 92.0 % | 0.242 |
| 1 % | 80.9 % | 0.344 |
| **0.5 %** | **75.5 %** | **0.381** |
| 0.1 % | 64.3 % | 0.436 |

The threshold built into the firmware is the one in bold. With the best
threshold for each tenth of the pairs, picked on the other nine tenths, 93.6
% of the pairs are told rightly (93.7 % before the model was turned into
integers). That is far from what face recognition can do:
[MobileFaceNet](https://arxiv.org/abs/1804.07573), the usual small model,
reports 99.5 % on all 6000 pairs, with five times the weights, pictures of
112 x 112 pixels in colour and many more of them to learn from. This model
is what fits the chip and trains in an hour on a desktop computer.

These numbers are for two single pictures from different days, cameras and
lights. At a desk the dongle compares a picture with the average of five
taken by the same camera, which is an easier task; how much easier has not
been measured. Nor has the time that the chip takes for a picture: 7.1
million multiplications on a 350 MHz core should be a fraction of a second.

### What the face check proves, and what it does not

- **The camera is the computer's.** The dongle cannot tell where a picture
  comes from. A program that is root on the computer can send it any
  picture, such as one it took of you earlier. So against such a program the
  check adds nothing; it still cannot press the button.
- **Against a program of the user's**, which is what the rest of fanguard is
  about, it adds nothing either: such a program could not press the button
  before, and the dongle's device and the camera helper are root's.
- **What it adds is about people.** Someone else at your desk, with the
  dongle plugged in and a request pending, cannot approve it with a press.
- **A photo of you does.** Nothing checks that the face in front of the
  camera is alive: a picture of you held up to it, on paper or on a phone,
  passes.
- **Some strangers pass.** By the table above, about one pair of different
  people in 200 passes, and the dongle looks at several pictures for one
  request. People who look alike pass more often than that.
- **The button guards the face.** Enrolling a face, replacing it and
  forgetting it take the button, and root on the computer; they do not take
  the face that is enrolled.
- A dongle with a face enrolled is of no use on a computer without a camera,
  or in the dark.

The check will mean more with a camera on the dongle itself, whose pictures
never pass through the computer. The chip has a port for one, but the Dabao
board does not bring its pins out: that takes a camera on SPI or another
board, and is what we want to do next.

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
- the camera helper, if a camera is given,

and the same goes for every folder and symlink on the way to them (whoever
can write to a folder can swap the file inside it). A folder with the sticky
bit, such as `/tmp`, is fine as long as the entry in it is root's. The
dongle's device must also be readable and writable by root alone, as the udev
rule sets it up; it is checked again each time the dongle is plugged back in.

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

runs the unit tests. `tests/gate-test.sh`, `tests/dongle-test.sh` and
`tests/face-test.sh` check the daemon end to end; they need root and a
throwaway VM, see the comments at their top. They use the dongle simulator,
which `dongle/build.sh` builds from the same code as the firmware (protocol,
button logic, signature, face check); only the code that touches the board's
hardware is not covered by it. `tests/face-test.sh` uses no camera: a script
stands in for the camera helper. The helper itself is checked by
`tests/camera-test.sh`, against the kernel's test camera (the `vivid`
driver), which shows no face; that the helper finds a face in a picture is
checked where the model is made, on the faces of LFW.
