"""Turning requests into the integers the network reads: feature schema v1.

This is the reference for the dongle's Rust code (`fanguard-dongle-core`,
module `model`), which must compute exactly the same integers. Everything
here is integer arithmetic, FNV-1a hashing and plain string rules, so that
both sides agree bit for bit.

Per request, the dongle computes a *token*: fields that describe the request
itself and its context since the dongle was powered on. When judging a
request, the network reads a window of the last `W` tokens (the current one
last), each extended with fields relative to the current request.
"""

from __future__ import annotations

from collections import deque
from functools import lru_cache

import numpy as np

from .reqtext import age_ms, ctime_s, t_ms
from .schema import APPROVED, DENIED, TIMEOUT

W = 64  # window: the current request and up to 63 before it
B = 512  # buckets of hashed fields
NB = 32  # buckets of numbers (log2)
TABLE = 2048  # entries of each direct-mapped table of the dongle's memory
RING = 256  # requests remembered in the ring, for counts over time

CLASSES = ("other", "ssh_key", "aws", "gcloud", "azure", "kube", "docker", "npmrc", "pypirc", "gitcred", "netrc",
           "gh", "gpg", "vault", "terraform", "browser_chromium", "browser_firefox", "kdbx", "wallet", "envfile",
           "keyring", "cargo", "ssh_other")


# ------------------------------------------------------------------ strings

@lru_cache(maxsize=1 << 16)
def fnv1a(s: str) -> int:
    h = 0x811C9DC5
    for b in s.encode("utf-8", "surrogateescape"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _digits(s: str) -> str:
    out, prev = [], False
    for ch in s:
        d = "0" <= ch <= "9"
        if d:
            if not prev:
                out.append("#")
        else:
            out.append(ch)
        prev = d
    return "".join(out)


def _home(s: str) -> str:
    if s.startswith("/home/"):
        j = s.find("/", 6)
        return "~" + (s[j:] if j >= 0 else "/")
    if s.startswith("/root/") or s == "/root":
        return "~" + s[5:]
    return s


def _hex_tokens(s: str) -> str:
    """Tokens of [a-f#] of 4 or more characters become '#'."""
    out, tok = [], []

    def flush():
        if len(tok) >= 4 and all(c in "abcdef#" for c in tok):
            out.append("#")
        else:
            out.extend(tok)
        tok.clear()

    for ch in s:
        if ch in "-_.@:/ ":
            flush()
            out.append(ch)
        else:
            tok.append(ch)
    flush()
    return "".join(out)


@lru_cache(maxsize=1 << 16)
def norm_path(p: str) -> str:
    return _hex_tokens(_digits(_home(p)))


@lru_cache(maxsize=1 << 16)
def norm_exe(e: str) -> str:
    return _hex_tokens(_digits(_home(e)))


@lru_cache(maxsize=1 << 16)
def cgroup_unit(c: str) -> str:
    j = c.rfind("/")
    return _hex_tokens(_digits(c[j + 1:]))


def basename(p: str) -> str:
    j = p.rfind("/")
    return p[j + 1:]


@lru_cache(maxsize=1 << 16)
def file_class(path: str) -> int:
    p = _home(path)
    b = basename(p)
    rules = (
        ("contains", "/.ssh/", "ssh"),
        ("contains", "/.aws/", "aws"), ("contains", "/.config/gcloud/", "gcloud"), ("contains", "/.azure/", "azure"),
        ("contains", "/.kube/", "kube"), ("contains", "/.docker/", "docker"), ("ends", "/.npmrc", "npmrc"),
        ("ends", "/.pypirc", "pypirc"), ("ends", ".git-credentials", "gitcred"), ("ends", "/.netrc", "netrc"),
        ("contains", "/.config/gh/", "gh"), ("contains", "/.gnupg/", "gpg"), ("ends", "/.vault-token", "vault"),
        ("contains", "/.terraform.d/", "terraform"), ("contains", "/.cargo/credentials", "cargo"),
        ("contains", "/google-chrome", "browser_chromium"), ("contains", "/chromium/", "browser_chromium"),
        ("contains", "/BraveSoftware/", "browser_chromium"), ("contains", "/microsoft-edge", "browser_chromium"),
        ("contains", "/vivaldi", "browser_chromium"), ("contains", "/.mozilla/", "browser_firefox"),
        ("contains", "/.librewolf/", "browser_firefox"), ("contains", "/.thunderbird/", "browser_firefox"),
        ("ends", ".kdbx", "kdbx"), ("ends", ".kdb", "kdbx"), ("contains", "/.password-store/", "kdbx"),
        ("contains", "/Bitwarden/", "kdbx"), ("contains", "/1Password/", "kdbx"),
        ("contains", "/.electrum", "wallet"), ("contains", "/.bitcoin/", "wallet"), ("contains", "/Exodus/", "wallet"),
        ("contains", "/.ethereum/", "wallet"), ("contains", "/Ledger Live/", "wallet"), ("contains", "wallet", "wallet"),
        ("contains", "/keyrings/", "keyring"),
    )
    if b.startswith(".env"):
        return CLASSES.index("envfile")
    for kind, pat, cls in rules:
        hit = (pat in p) if kind == "contains" else p.endswith(pat)
        if hit:
            if cls == "ssh":
                if b.endswith(".pub") or b in ("config", "known_hosts", "authorized_keys", "known_hosts.old"):
                    return CLASSES.index("ssh_other")
                return CLASSES.index("ssh_key")
            return CLASSES.index(cls)
    return 0


CG_KINDS = ("none", "container", "flatpak", "snap", "terminal", "system_service", "user_service", "session",
            "app_scope", "init", "other")


@lru_cache(maxsize=1 << 16)
def cgroup_kind(c: str) -> int:
    if not c:
        return 0
    u = c[c.rfind("/") + 1:]
    if "docker" in c or "libpod" in c or "containerd" in c or "/machine.slice/" in c or "lxc" in c:
        return 1
    if "app-flatpak-" in u:
        return 2
    if u.startswith("snap.") or "/snap." in c:
        return 3
    if "vte-spawn" in u or "konsole" in u or "Terminal" in u or "terminal" in u or "tmux" in u:
        return 4
    if c.startswith("/system.slice/") and u.endswith(".service"):
        return 5
    if u.endswith(".service"):
        return 6
    if u.startswith("session-") and u.endswith(".scope"):
        return 7
    if u.startswith("app-") and u.endswith(".scope"):
        return 8
    if u == "init.scope":
        return 9
    return 10


def lb(x: int) -> int:
    """log2 bucket: 0 for x <= 0, else the bit length, at most NB - 1."""
    if x <= 0:
        return 0
    return min(NB - 1, int(x).bit_length())


NONE_DT = NB - 1  # "never": the largest bucket

# ------------------------------------------------------------------ fields

CAT = (("exe", B), ("comm", B), ("par1", B), ("par2", B), ("par34", B), ("base", B), ("unit", B),
       ("pair", B), ("cls", 32), ("cgkind", 16), ("flags", 32), ("opmode", 8), ("profile", 4))
NUM = ("age", "size", "dt_prev", "dt_exe", "dt_pair", "dt_file", "dt_appr", "proc_reqs", "files60", "exes60",
       "req10m", "pair_cnt", "pair_appr", "exe_cnt", "den10m", "exeid", "hour", "dow", "ctime_age", "uptime", "nreq",
       "cmd_cnt", "dt_cmd")
DYN = ("outcome", "latency", "rel", "dt_cur")
FIELDS = [n for n, _ in CAT] + list(NUM) + list(DYN)
VOCAB = [v for _, v in CAT] + [NB] * len(NUM) + [4, NB, 32, NB]
N_STATIC = len(CAT) + len(NUM)
N_FIELDS = len(FIELDS)

OUTCOME_ID = {None: 0, APPROVED: 1, DENIED: 2, TIMEOUT: 3}


class Table:
    """Direct-mapped: slot = key % TABLE; a different key in the slot is evicted."""

    def __init__(self):
        self.key = [0] * TABLE
        self.used = [False] * TABLE
        self.cnt = [0] * TABLE
        self.appr = [0] * TABLE
        self.last = [0] * TABLE
        self.aux = [0] * TABLE

    def get(self, k):
        i = k % TABLE
        if self.used[i] and self.key[i] == k:
            return i
        return -1

    def slot(self, k):
        i = k % TABLE
        if not (self.used[i] and self.key[i] == k):
            self.used[i], self.key[i], self.cnt[i], self.appr[i], self.last[i], self.aux[i] = True, k, 0, 0, 0, 0
        return i


def _dec(d, k):
    if d[k] == 1:
        del d[k]
    else:
        d[k] -= 1


class Extractor:
    """The dongle's memory and feature computation, request by request."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.t_on = None
        self.n = 0
        self.exe_t, self.pair_t, self.file_t, self.cmd_t = Table(), Table(), Table(), Table()
        # The last RING requests, oldest first: (index, t_ms, exe_h, file_h, outcome). Counts over the
        # last 60 s and 10 min are over these only, kept incrementally (same result as scanning them).
        self.w60 = deque()
        self.w10 = deque()
        self.f60, self.e60 = {}, {}
        self.d10 = 0
        self.t_prev = None
        self.t_appr = None

    def token(self, r, t_ms: int) -> tuple:
        """Static fields of request r (as the current request) and its keys."""
        exe = norm_exe(r.exe)
        cls = file_class(r.path)
        npath = norm_path(r.path)
        exe_h, file_h = fnv1a(exe), fnv1a(npath)
        pair_h = fnv1a(exe + "|" + CLASSES[cls])
        ch = [norm_exe(x) for x in r.chain[:4]] + [""] * (4 - len(r.chain[:4]))
        in_home = exe.startswith("~/") or exe.startswith("/tmp/") or exe.startswith("/dev/shm/") \
            or exe.startswith("/var/tmp/") or exe.startswith("/run/user/")
        mismatch = r.comm.encode('utf-8', 'surrogateescape')[:15] != basename(r.exe).encode('utf-8', 'surrogateescape')[:15]
        flags = int(r.tty) | int(r.exe_root) << 1 | int(r.exe_pkg) << 2 | int(in_home) << 3 | int(mismatch) << 4
        opmode = (1 if r.op == "exec" else 0) * 3 + {"r": 0, "w": 1, "rw": 2}.get(r.mode, 0)
        comm = r.comm.encode('utf-8', 'surrogateescape')[:15].decode('utf-8', 'surrogateescape')
        cat = [fnv1a(exe) % B, fnv1a(comm) % B, fnv1a(ch[0]) % B, fnv1a(ch[1]) % B,
               fnv1a(ch[2] + "|" + ch[3]) % B, fnv1a(basename(npath)) % B, fnv1a(cgroup_unit(r.cgroup)) % B,
               pair_h % B, cls, cgroup_kind(r.cgroup), flags, opmode,
               1 if r.profile == "work" else 0]
        if self.t_on is None:
            self.t_on = t_ms

        def since(tab, k):
            i = tab.get(k)
            return lb(t_ms - tab.last[i]) if i >= 0 else NONE_DT

        cmd_h = fnv1a(r.cmd_hash)
        ie, ip, ic = self.exe_t.get(exe_h), self.pair_t.get(pair_h), self.cmd_t.get(cmd_h)
        exe_id = fnv1a(r.exe_id)
        if ie < 0:
            exeid_state = 0
        elif self.exe_t.aux[ie] == exe_id:
            exeid_state = 1
        else:
            exeid_state = 2
        f60, e60, n10, d10 = self._windows(t_ms)
        t_s = t_ms // 1000
        num = [lb(age_ms(r)), lb(r.size), lb(t_ms - self.t_prev) if self.t_prev is not None else NONE_DT,
               since(self.exe_t, exe_h), since(self.pair_t, pair_h), since(self.file_t, file_h),
               lb(t_ms - self.t_appr) if self.t_appr is not None else NONE_DT, lb(r.proc_reqs),
               min(NB - 1, f60), min(NB - 1, e60), min(NB - 1, n10),
               lb(self.pair_t.cnt[ip]) if ip >= 0 else 0, lb(self.pair_t.appr[ip]) if ip >= 0 else 0,
               lb(self.exe_t.cnt[ie]) if ie >= 0 else 0, min(NB - 1, d10), exeid_state, (t_s // 3600) % 24,
               (t_s // 86400) % 7, lb(t_s - ctime_s(r)), lb(t_ms - self.t_on), lb(self.n),
               lb(self.cmd_t.cnt[ic]) if ic >= 0 else 0, since(self.cmd_t, cmd_h)]
        keys = (exe_h, file_h, r.pid, cls, pair_h, exe_id, cmd_h)
        return cat + num, keys

    def _windows(self, t_ms):
        """Distinct files and programs in the last 60 s, requests and
        denials or timeouts in the last 10 min, among the last RING requests."""
        oldest = self.n - RING
        while self.w60 and (self.w60[0][0] < oldest or t_ms - self.w60[0][1] > 60_000):
            _, _, eh, fh, _ = self.w60.popleft()
            _dec(self.f60, fh)
            _dec(self.e60, eh)
        while self.w10 and (self.w10[0][0] < oldest or t_ms - self.w10[0][1] > 600_000):
            self.d10 -= self.w10.popleft()[4] in (2, 3)
        return len(self.f60), len(self.e60), len(self.w10), self.d10

    def commit(self, keys, t_ms: int, outcome: str):
        """After the answer: remember the request."""
        exe_h, file_h, pid, cls, pair_h, exe_id, cmd_h = keys
        oc = OUTCOME_ID[outcome]
        for tab, k in ((self.exe_t, exe_h), (self.pair_t, pair_h), (self.file_t, file_h), (self.cmd_t, cmd_h)):
            i = tab.slot(k)
            tab.cnt[i] += 1
            tab.appr[i] += oc == 1
            tab.last[i] = t_ms
        self.exe_t.aux[self.exe_t.get(exe_h)] = exe_id
        e = (self.n, t_ms, exe_h, file_h, oc)
        self.w60.append(e)
        self.f60[file_h] = self.f60.get(file_h, 0) + 1
        self.e60[exe_h] = self.e60.get(exe_h, 0) + 1
        self.w10.append(e)
        self.d10 += oc in (2, 3)
        self.t_prev = t_ms
        if oc == 1:
            self.t_appr = t_ms
        self.n += 1


def latency_ms(a) -> int:
    return int(round(a.t_answer * 1000)) - t_ms(a.req)


def extract(answered: list) -> dict:
    """Features of a host's answered stream, as arrays (one row per request)."""
    ex = Extractor()
    n = len(answered)
    stat = np.zeros((n, N_STATIC), np.int16)
    keys = np.zeros((n, 5), np.int64)  # exe_h, file_h, pid, cls, pair_h
    t = np.zeros(n, np.int64)
    oc = np.zeros(n, np.int8)
    lat = np.zeros(n, np.int8)
    seg = np.zeros(n, np.int64)  # index of the first request since the last power cycle
    label = np.zeros(n, np.int8)
    fam = []
    epi = np.zeros(n, np.int64)
    start = 0
    for i, a in enumerate(answered):
        if a.reset_before:
            ex.reset()
            start = i
        tm = t_ms(a.req)
        row, k = ex.token(a.req, tm)
        stat[i] = row
        keys[i] = k[:5]
        t[i] = tm
        oc[i] = OUTCOME_ID[a.outcome]
        lat[i] = lb(latency_ms(a))
        seg[i] = start
        label[i] = a.req.label
        fam.append(a.req.family)
        epi[i] = a.req.episode
        ex.commit(k, tm, a.outcome)
    return dict(stat=stat, keys=keys, t=t, oc=oc, lat=lat, seg=seg, label=label, fam=np.array(fam), epi=epi)


def window(d: dict, i: int) -> np.ndarray:
    """The network's input for request i: [W, N_FIELDS] ints, the current
    request last, empty slots before the first request since power on are -1."""
    out = np.full((W, N_FIELDS), -1, np.int32)
    lo = max(d["seg"][i], i - W + 1)
    idx = np.arange(lo, i + 1)
    k = len(idx)
    out[W - k:, :N_STATIC] = d["stat"][idx]
    ke = d["keys"]
    cur = ke[i]
    same = ke[idx] == cur  # exe, file, pid, cls, pair
    rel = same[:, 0] | same[:, 1] << 1 | same[:, 2] << 2 | same[:, 3] << 3 | same[:, 4] << 4
    o = d["oc"][idx].astype(np.int32)
    la = d["lat"][idx].astype(np.int32)
    o[-1], la[-1] = 0, 0  # the current request has no answer yet
    dtc = np.array([lb(int(d["t"][i] - d["t"][j])) for j in idx], np.int32)
    out[W - k:, N_STATIC + 0] = o
    out[W - k:, N_STATIC + 1] = la
    out[W - k:, N_STATIC + 2] = rel
    out[W - k:, N_STATIC + 3] = dtc
    return out


def _lb_np(x: np.ndarray) -> np.ndarray:
    x = np.asarray(x, np.int64)
    _, e = np.frexp(np.maximum(x, 1).astype(np.float64))
    return np.where(x <= 0, 0, np.minimum(NB - 1, e)).astype(np.int32)


def windows(d: dict, rows: np.ndarray) -> np.ndarray:
    """`window` for many requests at once: [len(rows), W, N_FIELDS]."""
    rows = np.asarray(rows, np.int64)
    idx = rows[:, None] - (W - 1) + np.arange(W)[None, :]
    valid = idx >= d["seg"][rows][:, None]
    idc = np.where(valid, idx, rows[:, None])
    out = np.empty((len(rows), W, N_FIELDS), np.int32)
    out[:, :, :N_STATIC] = d["stat"][idc]
    ke = d["keys"]
    same = ke[idc] == ke[rows][:, None, :]
    rel = same[..., 0] | same[..., 1] << 1 | same[..., 2] << 2 | same[..., 3] << 3 | same[..., 4] << 4
    o = d["oc"][idc].astype(np.int32)
    la = d["lat"][idc].astype(np.int32)
    o[:, -1] = 0
    la[:, -1] = 0
    out[:, :, N_STATIC + 0] = o
    out[:, :, N_STATIC + 1] = la
    out[:, :, N_STATIC + 2] = rel
    out[:, :, N_STATIC + 3] = _lb_np(d["t"][rows][:, None] - d["t"][idc])
    out[~valid] = -1
    return out
