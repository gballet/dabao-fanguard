# dabao-fanguard

`dabao-fanguard` is a small C daemon built and packaged with Zig.

## Build

```sh
zig build
```

The executable is written to `zig-out/bin/dabao-fanguard`.

## Run

```sh
zig-out/bin/dabao-fanguard
```

By default the process daemonizes and remains idle until it receives `SIGINT`
or `SIGTERM`. Pass `--foreground` to keep it attached to the current terminal,
and `--pid-file <path>` to record the daemon process ID:

```sh
zig-out/bin/dabao-fanguard --foreground --pid-file /tmp/dabao-fanguard.pid
```