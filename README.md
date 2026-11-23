# dabao-fanguard

`dabao-fanguard` asks for approval whenever a watched file is opened or
executed: a Continue/Deny dialog today, a hardware dongle later. It uses
fanotify permission events, so it runs on Linux, as root.

The event loop and system calls are in C (`src/daemon.c`). The command line
and every string that comes from outside (`/proc`, `readlink()`, kernel event
records) are parsed in Zig on bounds-checked slices (`src/args.zig`,
`src/text.zig`); `src/fanguard.h` is the interface between the two.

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

## Test

```sh
zig build test
```

runs the unit tests. `tests/gate-test.sh` checks the daemon end to end; it
needs root and a throwaway VM, see the comment at its top.
