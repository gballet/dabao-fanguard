//! Feature schema v1: the integers the network reads, computed from the
//! request text (`fanguard-request-v4`) and the dongle's memory since power
//! on. The reference is `model/fgmodel/features.py`; both must agree bit for
//! bit, which `tests` checks against vectors that the Python code wrote.

use std::collections::VecDeque;

/// Window: the current request and up to `W - 1` before it.
pub const W: usize = 64;
/// Buckets of hashed fields.
pub const B: u32 = 512;
/// Buckets of numbers (log2).
pub const NB: i32 = 32;
const TABLE: usize = 2048;
const RING: u64 = 256;
const NONE_DT: i32 = NB - 1;

/// Static fields: 13 categorical, then 23 numbers.
pub const N_STATIC: usize = 36;
/// Static fields, then outcome, latency, relation to the current request,
/// time to the current request.
pub const N_FIELDS: usize = N_STATIC + 4;

const CLASSES: [&str; 23] = [
    "other", "ssh_key", "aws", "gcloud", "azure", "kube", "docker", "npmrc", "pypirc", "gitcred", "netrc", "gh",
    "gpg", "vault", "terraform", "browser_chromium", "browser_firefox", "kdbx", "wallet", "envfile", "keyring",
    "cargo", "ssh_other",
];

pub fn fnv1a(s: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in s {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// log2 bucket: 0 for x <= 0, else the bit length, at most NB - 1.
pub fn lb(x: i64) -> i32 {
    if x <= 0 {
        0
    } else {
        ((64 - (x as u64).leading_zeros()) as i32).min(NB - 1)
    }
}

fn digits(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut prev = false;
    for &c in s {
        let d = c.is_ascii_digit();
        if d {
            if !prev {
                out.push(b'#');
            }
        } else {
            out.push(c);
        }
        prev = d;
    }
    out
}

fn home(s: &[u8]) -> Vec<u8> {
    if s.starts_with(b"/home/") {
        let mut out = vec![b'~'];
        match s[6..].iter().position(|&c| c == b'/') {
            Some(j) => out.extend_from_slice(&s[6 + j..]),
            None => out.push(b'/'),
        }
        return out;
    }
    if s.starts_with(b"/root/") || s == b"/root" {
        let mut out = vec![b'~'];
        out.extend_from_slice(&s[5..]);
        return out;
    }
    s.to_vec()
}

fn hex_tokens(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut tok: Vec<u8> = Vec::new();
    fn flush(out: &mut Vec<u8>, tok: &mut Vec<u8>) {
        if tok.len() >= 4 && tok.iter().all(|c| b"abcdef#".contains(c)) {
            out.push(b'#');
        } else {
            out.extend_from_slice(tok);
        }
        tok.clear();
    }
    for &c in s {
        if b"-_.@:/ ".contains(&c) {
            flush(&mut out, &mut tok);
            out.push(c);
        } else {
            tok.push(c);
        }
    }
    flush(&mut out, &mut tok);
    out
}

/// Paths and programs: home folder as `~`, digit runs as `#`, hex-like tokens as `#`.
pub fn norm(s: &[u8]) -> Vec<u8> {
    hex_tokens(&digits(&home(s)))
}

fn basename(s: &[u8]) -> &[u8] {
    match s.iter().rposition(|&c| c == b'/') {
        Some(j) => &s[j + 1..],
        None => s,
    }
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    n.is_empty() || h.windows(n.len()).any(|w| w == n)
}

fn class_index(name: &str) -> i32 {
    CLASSES.iter().position(|&c| c == name).unwrap() as i32
}

pub fn file_class(path: &[u8]) -> i32 {
    let p = home(path);
    let b = basename(&p);
    const RULES: &[(bool, &[u8], &str)] = &[
        (true, b"/.ssh/", "ssh"),
        (true, b"/.aws/", "aws"),
        (true, b"/.config/gcloud/", "gcloud"),
        (true, b"/.azure/", "azure"),
        (true, b"/.kube/", "kube"),
        (true, b"/.docker/", "docker"),
        (false, b"/.npmrc", "npmrc"),
        (false, b"/.pypirc", "pypirc"),
        (false, b".git-credentials", "gitcred"),
        (false, b"/.netrc", "netrc"),
        (true, b"/.config/gh/", "gh"),
        (true, b"/.gnupg/", "gpg"),
        (false, b"/.vault-token", "vault"),
        (true, b"/.terraform.d/", "terraform"),
        (true, b"/.cargo/credentials", "cargo"),
        (true, b"/google-chrome", "browser_chromium"),
        (true, b"/chromium/", "browser_chromium"),
        (true, b"/BraveSoftware/", "browser_chromium"),
        (true, b"/microsoft-edge", "browser_chromium"),
        (true, b"/vivaldi", "browser_chromium"),
        (true, b"/.mozilla/", "browser_firefox"),
        (true, b"/.librewolf/", "browser_firefox"),
        (true, b"/.thunderbird/", "browser_firefox"),
        (false, b".kdbx", "kdbx"),
        (false, b".kdb", "kdbx"),
        (true, b"/.password-store/", "kdbx"),
        (true, b"/Bitwarden/", "kdbx"),
        (true, b"/1Password/", "kdbx"),
        (true, b"/.electrum", "wallet"),
        (true, b"/.bitcoin/", "wallet"),
        (true, b"/Exodus/", "wallet"),
        (true, b"/.ethereum/", "wallet"),
        (true, b"/Ledger Live/", "wallet"),
        (true, b"wallet", "wallet"),
        (true, b"/keyrings/", "keyring"),
    ];
    if b.starts_with(b".env") {
        return class_index("envfile");
    }
    for &(is_contains, pat, cls) in RULES {
        let hit = if is_contains { contains(&p, pat) } else { p.ends_with(pat) };
        if hit {
            if cls == "ssh" {
                let other: [&[u8]; 4] = [b"config", b"known_hosts", b"authorized_keys", b"known_hosts.old"];
                if b.ends_with(b".pub") || other.contains(&b) {
                    return class_index("ssh_other");
                }
                return class_index("ssh_key");
            }
            return class_index(cls);
        }
    }
    0
}

pub fn cgroup_kind(c: &[u8]) -> i32 {
    if c.is_empty() {
        return 0;
    }
    let u = basename(c);
    if contains(c, b"docker") || contains(c, b"libpod") || contains(c, b"containerd") || contains(c, b"/machine.slice/")
        || contains(c, b"lxc")
    {
        return 1;
    }
    if contains(u, b"app-flatpak-") {
        return 2;
    }
    if u.starts_with(b"snap.") || contains(c, b"/snap.") {
        return 3;
    }
    if contains(u, b"vte-spawn") || contains(u, b"konsole") || contains(u, b"Terminal") || contains(u, b"terminal")
        || contains(u, b"tmux")
    {
        return 4;
    }
    if c.starts_with(b"/system.slice/") && u.ends_with(b".service") {
        return 5;
    }
    if u.ends_with(b".service") {
        return 6;
    }
    if u.starts_with(b"session-") && u.ends_with(b".scope") {
        return 7;
    }
    if u.starts_with(b"app-") && u.ends_with(b".scope") {
        return 8;
    }
    if u == b"init.scope" {
        return 9;
    }
    10
}

fn cgroup_unit(c: &[u8]) -> Vec<u8> {
    hex_tokens(&digits(basename(c)))
}

// ------------------------------------------------------------------ request text

/// The fields of a `fanguard-request-v4` that the model reads, unescaped.
#[derive(Default, Clone, Debug)]
pub struct Req {
    pub t_ms: i64,
    pub profile: Vec<u8>,
    pub op: Vec<u8>,
    pub path: Vec<u8>,
    pub size: i64,
    pub ctime_s: i64,
    pub pid: i64,
    pub comm: Vec<u8>,
    pub exe: Vec<u8>,
    pub mode: Vec<u8>,
    pub parents: [Vec<u8>; 4],
    pub age_ms: i64,
    pub tty: bool,
    pub cgroup: Vec<u8>,
    pub exe_root: bool,
    pub exe_pkg: bool,
    pub exe_id: Vec<u8>,
    pub cmd_hash: Vec<u8>,
    pub proc_reqs: i64,
}

fn unescape(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%' && i + 2 < v.len() {
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            if let (Some(a), Some(b)) = (hex(v[i + 1]), hex(v[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

fn int(v: &[u8]) -> Option<i64> {
    std::str::from_utf8(v).ok()?.parse().ok()
}

impl Req {
    /// Parses a request; None if it is not a v4 request or lacks `time_ms`.
    pub fn parse(text: &[u8]) -> Option<Req> {
        let mut lines = text.split(|&c| c == b'\n');
        if lines.next()? != b"fanguard-request-v4" {
            return None;
        }
        let mut r = Req::default();
        let mut have_time = false;
        for line in lines {
            let Some(eq) = line.iter().position(|&c| c == b'=') else { continue };
            let (k, v) = (&line[..eq], &line[eq + 1..]);
            match k {
                b"time_ms" => {
                    r.t_ms = int(v)?;
                    have_time = true;
                }
                b"profile" => r.profile = unescape(v),
                b"op" => r.op = unescape(v),
                b"path" => r.path = unescape(v),
                b"size" => r.size = int(v)?,
                b"ctime" => {
                    let dot = v.iter().position(|&c| c == b'.').unwrap_or(v.len());
                    r.ctime_s = int(&v[..dot])?;
                }
                b"pid" => r.pid = int(v)?,
                b"comm" => r.comm = unescape(v),
                b"exe" => r.exe = unescape(v),
                b"mode" => r.mode = unescape(v),
                b"parent1" => r.parents[0] = unescape(v),
                b"parent2" => r.parents[1] = unescape(v),
                b"parent3" => r.parents[2] = unescape(v),
                b"parent4" => r.parents[3] = unescape(v),
                b"age_ms" => r.age_ms = int(v)?,
                b"tty" => r.tty = v == b"1",
                b"cgroup" => r.cgroup = unescape(v),
                b"exe_root" => r.exe_root = v == b"1",
                b"exe_pkg" => r.exe_pkg = v == b"1",
                b"exe_id" => r.exe_id = unescape(v),
                b"cmd_hash" => r.cmd_hash = unescape(v),
                b"proc_reqs" => r.proc_reqs = int(v)?,
                _ => {}
            }
        }
        have_time.then_some(r)
    }
}

// ------------------------------------------------------------------ memory

/// Direct-mapped: slot = key % TABLE; a different key in the slot is evicted.
struct Table {
    key: Vec<u32>,
    used: Vec<bool>,
    cnt: Vec<u32>,
    appr: Vec<u32>,
    last: Vec<i64>,
    aux: Vec<u32>,
}

impl Table {
    fn new() -> Table {
        Table {
            key: vec![0; TABLE],
            used: vec![false; TABLE],
            cnt: vec![0; TABLE],
            appr: vec![0; TABLE],
            last: vec![0; TABLE],
            aux: vec![0; TABLE],
        }
    }
    fn get(&self, k: u32) -> Option<usize> {
        let i = k as usize % TABLE;
        (self.used[i] && self.key[i] == k).then_some(i)
    }
    fn slot(&mut self, k: u32) -> usize {
        let i = k as usize % TABLE;
        if !(self.used[i] && self.key[i] == k) {
            self.used[i] = true;
            self.key[i] = k;
            self.cnt[i] = 0;
            self.appr[i] = 0;
            self.last[i] = 0;
            self.aux[i] = 0;
        }
        i
    }
    fn since(&self, k: u32, t: i64) -> i32 {
        self.get(k).map_or(NONE_DT, |i| lb(t - self.last[i]))
    }
}

/// A request as the window remembers it.
#[derive(Clone, Copy)]
pub struct Token {
    pub stat: [i32; N_STATIC],
    exe_h: u32,
    file_h: u32,
    pid: i64,
    cls: i32,
    pair_h: u32,
    exe_id: u32,
    cmd_h: u32,
    t_ms: i64,
    outcome: i32,
    lat: i32,
}

/// The user's answer, as the dongle saw it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Approved = 1,
    Denied = 2,
    Timeout = 3,
}

struct Seen {
    idx: u64,
    t: i64,
    exe_h: u32,
    file_h: u32,
    oc: i32,
}

fn inc(v: &mut Vec<(u32, u32)>, k: u32) {
    match v.iter_mut().find(|e| e.0 == k) {
        Some(e) => e.1 += 1,
        None => v.push((k, 1)),
    }
}

fn dec(v: &mut Vec<(u32, u32)>, k: u32) {
    if let Some(i) = v.iter().position(|e| e.0 == k) {
        if v[i].1 == 1 {
            v.swap_remove(i);
        } else {
            v[i].1 -= 1;
        }
    }
}

/// The dongle's memory since power on, and feature computation.
pub struct Extractor {
    t_on: Option<i64>,
    n: u64,
    exe_t: Table,
    pair_t: Table,
    file_t: Table,
    cmd_t: Table,
    w60: VecDeque<Seen>,
    w10: VecDeque<Seen>,
    f60: Vec<(u32, u32)>,
    e60: Vec<(u32, u32)>,
    d10: u32,
    t_prev: Option<i64>,
    t_appr: Option<i64>,
    history: VecDeque<Token>,
}

impl Default for Extractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor {
    pub fn new() -> Extractor {
        Extractor {
            t_on: None,
            n: 0,
            exe_t: Table::new(),
            pair_t: Table::new(),
            file_t: Table::new(),
            cmd_t: Table::new(),
            w60: VecDeque::new(),
            w10: VecDeque::new(),
            f60: Vec::new(),
            e60: Vec::new(),
            d10: 0,
            t_prev: None,
            t_appr: None,
            history: VecDeque::with_capacity(W),
        }
    }

    /// The dongle lost power: it remembers nothing.
    pub fn reset(&mut self) {
        *self = Extractor::new();
    }

    fn windows(&mut self, t: i64) -> (i32, i32, i32, i32) {
        let oldest = self.n as i64 - RING as i64;
        while let Some(e) = self.w60.front() {
            if (e.idx as i64) < oldest || t - e.t > 60_000 {
                let e = self.w60.pop_front().unwrap();
                dec(&mut self.f60, e.file_h);
                dec(&mut self.e60, e.exe_h);
            } else {
                break;
            }
        }
        while let Some(e) = self.w10.front() {
            if (e.idx as i64) < oldest || t - e.t > 600_000 {
                let e = self.w10.pop_front().unwrap();
                if e.oc == 2 || e.oc == 3 {
                    self.d10 -= 1;
                }
            } else {
                break;
            }
        }
        (self.f60.len() as i32, self.e60.len() as i32, self.w10.len() as i32, self.d10 as i32)
    }

    /// The token of a new request, judged as the current one.
    pub fn token(&mut self, r: &Req) -> Token {
        let t = r.t_ms;
        let exe = norm(&r.exe);
        let cls = file_class(&r.path);
        let npath = norm(&r.path);
        let exe_h = fnv1a(&exe);
        let file_h = fnv1a(&npath);
        let mut pk = exe.clone();
        pk.push(b'|');
        pk.extend_from_slice(CLASSES[cls as usize].as_bytes());
        let pair_h = fnv1a(&pk);
        let ch: Vec<Vec<u8>> = r.parents.iter().map(|p| if p.is_empty() { Vec::new() } else { norm(p) }).collect();
        let in_home = [&b"~/"[..], b"/tmp/", b"/dev/shm/", b"/var/tmp/", b"/run/user/"].iter().any(|p| exe.starts_with(p));
        let comm = &r.comm[..r.comm.len().min(15)];
        let base_exe = basename(&r.exe);
        let mismatch = comm != &base_exe[..base_exe.len().min(15)];
        let flags = r.tty as i32 | (r.exe_root as i32) << 1 | (r.exe_pkg as i32) << 2 | (in_home as i32) << 3
            | (mismatch as i32) << 4;
        let opmode = if r.op == b"exec" { 3 } else { 0 }
            + match r.mode.as_slice() {
                b"w" => 1,
                b"rw" => 2,
                _ => 0,
            };
        let mut p34 = ch[2].clone();
        p34.push(b'|');
        p34.extend_from_slice(&ch[3]);
        let npath_base = basename(&npath);
        if self.t_on.is_none() {
            self.t_on = Some(t);
        }
        let cmd_h = fnv1a(&r.cmd_hash);
        let exe_id = fnv1a(&r.exe_id);
        let (ie, ip, ic) = (self.exe_t.get(exe_h), self.pair_t.get(pair_h), self.cmd_t.get(cmd_h));
        let exeid_state = match ie {
            None => 0,
            Some(i) if self.exe_t.aux[i] == exe_id => 1,
            Some(_) => 2,
        };
        let (f60, e60, n10, d10) = self.windows(t);
        let t_s = t.div_euclid(1000);
        let cnt = |tab: &Table, i: Option<usize>| i.map_or(0, |i| lb(tab.cnt[i] as i64));
        let stat: [i32; N_STATIC] = [
            (fnv1a(&exe) % B) as i32,
            (fnv1a(comm) % B) as i32,
            (fnv1a(&ch[0]) % B) as i32,
            (fnv1a(&ch[1]) % B) as i32,
            (fnv1a(&p34) % B) as i32,
            (fnv1a(npath_base) % B) as i32,
            (fnv1a(&cgroup_unit(&r.cgroup)) % B) as i32,
            (pair_h % B) as i32,
            cls,
            cgroup_kind(&r.cgroup),
            flags,
            opmode,
            (r.profile == b"work") as i32,
            lb(r.age_ms),
            lb(r.size),
            self.t_prev.map_or(NONE_DT, |p| lb(t - p)),
            self.exe_t.since(exe_h, t),
            self.pair_t.since(pair_h, t),
            self.file_t.since(file_h, t),
            self.t_appr.map_or(NONE_DT, |p| lb(t - p)),
            lb(r.proc_reqs),
            f60.min(NB - 1),
            e60.min(NB - 1),
            n10.min(NB - 1),
            cnt(&self.pair_t, ip),
            ip.map_or(0, |i| lb(self.pair_t.appr[i] as i64)),
            cnt(&self.exe_t, ie),
            d10.min(NB - 1),
            exeid_state,
            (t_s.div_euclid(3600) % 24) as i32,
            (t_s.div_euclid(86400) % 7) as i32,
            lb(t_s - r.ctime_s),
            lb(t - self.t_on.unwrap()),
            lb(self.n as i64),
            cnt(&self.cmd_t, ic),
            self.cmd_t.since(cmd_h, t),
        ];
        Token { stat, exe_h, file_h, pid: r.pid, cls, pair_h, exe_id, cmd_h, t_ms: t, outcome: 0, lat: 0 }
    }

    /// The network's input for `cur`, the current request's token: the
    /// window, oldest first, the current request last, -1 in empty slots.
    pub fn window(&self, cur: &Token, out: &mut [[i32; N_FIELDS]; W]) {
        let k = self.history.len().min(W - 1);
        for row in out.iter_mut() {
            *row = [-1; N_FIELDS];
        }
        let start = W - 1 - k;
        let hist = self.history.iter().skip(self.history.len() - k).chain(std::iter::once(cur));
        for (slot, tok) in out[start..].iter_mut().zip(hist) {
            slot[..N_STATIC].copy_from_slice(&tok.stat);
            let rel = (tok.exe_h == cur.exe_h) as i32
                | ((tok.file_h == cur.file_h) as i32) << 1
                | ((tok.pid == cur.pid) as i32) << 2
                | ((tok.cls == cur.cls) as i32) << 3
                | ((tok.pair_h == cur.pair_h) as i32) << 4;
            slot[N_STATIC] = tok.outcome;
            slot[N_STATIC + 1] = tok.lat;
            slot[N_STATIC + 2] = rel;
            slot[N_STATIC + 3] = lb(cur.t_ms - tok.t_ms);
        }
        // the current request has no answer yet
        out[W - 1][N_STATIC] = 0;
        out[W - 1][N_STATIC + 1] = 0;
    }

    /// After the answer: remember the request.
    pub fn commit(&mut self, mut tok: Token, outcome: Outcome, latency_ms: i64) {
        let t = tok.t_ms;
        let oc = outcome as i32;
        for (tab, k) in [
            (&mut self.exe_t, tok.exe_h),
            (&mut self.pair_t, tok.pair_h),
            (&mut self.file_t, tok.file_h),
            (&mut self.cmd_t, tok.cmd_h),
        ] {
            let i = tab.slot(k);
            tab.cnt[i] += 1;
            tab.appr[i] += (oc == 1) as u32;
            tab.last[i] = t;
        }
        let i = self.exe_t.get(tok.exe_h).unwrap();
        self.exe_t.aux[i] = tok.exe_id;
        for q in [&mut self.w60, &mut self.w10] {
            q.push_back(Seen { idx: self.n, t, exe_h: tok.exe_h, file_h: tok.file_h, oc });
        }
        inc(&mut self.f60, tok.file_h);
        inc(&mut self.e60, tok.exe_h);
        if oc == 2 || oc == 3 {
            self.d10 += 1;
        }
        self.t_prev = Some(t);
        if oc == 1 {
            self.t_appr = Some(t);
        }
        self.n += 1;
        tok.outcome = oc;
        tok.lat = lb(latency_ms);
        if self.history.len() == W - 1 {
            self.history.pop_front();
        }
        self.history.push_back(tok);
    }
}
