"""Merging requests into what one dongle sees: one request at a time, the
user's answers, and power cycles.

The daemon asks the dongle about one request at a time; a request that
arrives while another waits is answered after it. The user's answer depends
only on whether the user is there and on habit, not on the model: the model
is judged on whether it warns, and its warning does not change the history.
"""

from __future__ import annotations

import math
import random

from .schema import APPROVED, DENIED, TIMEOUT, Answered, Host, Request

DAY = 86400.0
TIMEOUT_S = 30.0


def assemble(h: Host, reqs: list, rng: random.Random, reset_p: float = 0.5) -> list:
    """Requests in time order -> answered requests. `reset_p` is the chance
    per night that the dongle loses power (a laptop unplugged or asleep)."""
    reqs = sorted(reqs, key=lambda r: r.t)
    # A file's ctime is its last change before the request: generators run one after another, so the
    # ctime they saw may come from writes later in the month.
    ctime0 = getattr(h, "ctime0", {})
    last_write = {}
    for r in reqs:
        r.ctime = last_write.get(r.path, ctime0.get(r.path, min(r.ctime, r.t)))
        if "w" in r.mode:
            last_write[r.path] = r.t
    out = []
    busy_until = -1e18
    last_day = None
    for r in reqs:
        day = math.floor((r.t / DAY) + h.tz / 24 - 0.2)  # nights start around 05:00 local
        reset = False
        if last_day is not None and day != last_day:
            reset = any(rng.random() < reset_p for _ in range(day - last_day))
        last_day = day
        shown = max(r.t, busy_until)
        local_h = ((r.t / 3600) + h.tz) % 24
        away = local_h < 7 or local_h > 22
        if r.label:
            # habit: most attack requests that look routine get approved
            u = rng.random()
            outcome = APPROVED if (not away and u < 0.6) else (DENIED if (not away and u < 0.85) else TIMEOUT)
        elif away:
            outcome = TIMEOUT if rng.random() < 0.9 else APPROVED
        else:
            u = rng.random()
            outcome = APPROVED if u < 0.96 else (DENIED if u < 0.98 else TIMEOUT)
        if outcome == TIMEOUT:
            lat = TIMEOUT_S
        else:
            lat = min(TIMEOUT_S - 0.5, 2.0 + math.exp(rng.gauss(math.log(1.8), 0.6)))
        busy_until = shown + lat
        out.append(Answered(req=r, outcome=outcome, t_answer=busy_until, reset_before=reset))
    return out
