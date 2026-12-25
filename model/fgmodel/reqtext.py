"""Request text, version 4: today's `fanguard-request-v3` plus the fields
the model reads. The daemon would write it and the dongle parse it; its
SHA-256 is what the dongle signs, so the dongle judges exactly what it signs.

Values are percent-escaped like v3 (control characters and '%'). Times are
in milliseconds; `ctime` keeps v3's seconds.nanoseconds.
"""

from __future__ import annotations

import math

from .schema import Request


def esc(s: str) -> str:
    out = []
    for b in s.encode("utf-8", "surrogateescape"):
        if b < 0x20 or b == 0x7F or b == 0x25:
            out.append(f"%{b:02X}")
        else:
            out.append(chr(b) if b < 0x80 else bytes([b]).decode("latin-1"))
    return "".join(out)


def t_ms(r: Request) -> int:
    return int(round(r.t * 1000))


def age_ms(r: Request) -> int:
    return int(r.age * 1000)


def ctime_s(r: Request) -> int:
    return math.floor(r.ctime)


def format(r: Request, nonce: str = "00" * 16) -> str:
    ct = r.ctime - math.floor(r.ctime)
    lines = [
        "fanguard-request-v4", f"nonce={nonce}", f"time={t_ms(r) // 1000}", f"time_ms={t_ms(r)}",
        f"host={esc(r.host)}", f"profile={r.profile}", f"op={r.op}", f"path={esc(r.path)}", "dev=0:0",
        "fsid=0000000000000000", f"ino={r.ino}", f"size={r.size}",
        f"ctime={ctime_s(r)}.{min(999_999_999, int(ct * 1e9)):09d}", f"pid={r.pid}", f"ppid={r.ppid}",
        f"uid={r.uid}", f"comm={esc(r.comm)}", f"exe={esc(r.exe)}", f"mode={r.mode}",
    ]
    for i, p in enumerate(r.chain[:4]):
        lines.append(f"parent{i + 1}={esc(p)}")
    lines += [f"age_ms={age_ms(r)}", f"tty={int(r.tty)}", f"cgroup={esc(r.cgroup)}", f"exe_root={int(r.exe_root)}",
              f"exe_pkg={int(r.exe_pkg)}", f"exe_id={esc(r.exe_id)}", f"cmd_hash={esc(r.cmd_hash)}",
              f"proc_reqs={r.proc_reqs}"]
    return "\n".join(lines) + "\n"
