"""What a generator emits: one record per approval request.

A record holds what the daemon would put in the request it sends to the
dongle (today's `fanguard-request-v3` fields plus the new ones from the
protocol change), and labels that only the evaluation reads. Generators of
benign use and of attacks both emit `Request` records and nothing else; the
timeline (`timeline.py`) merges them, decides the user's answers and the
dongle's power cycles.

Times are seconds since the start of the simulation (a Monday, 00:00 UTC).
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Ops and open modes, as the daemon reports them.
OPS = ("open", "exec")
MODES = ("r", "w", "rw")

# The user's answer to a request, as the dongle sees it.
APPROVED, DENIED, TIMEOUT = "approved", "denied", "timeout"


@dataclass
class Request:
    t: float  # when the open happened (host clock)
    host: str  # machine id
    profile: str  # "personal" or "work"
    op: str  # "open" or "exec"
    path: str  # absolute path of the protected file
    ino: int  # inode of the file
    size: int  # bytes
    ctime: float  # last change of the file, same clock as t
    pid: int
    ppid: int
    uid: int
    comm: str  # the process's own name, which it can set
    exe: str  # /proc/PID/exe
    # New fields (protocol change)
    mode: str = "r"  # open mode: r, w or rw
    chain: tuple = ()  # exe of up to 4 ancestors, nearest first
    age: float = 0.0  # seconds since the process started
    tty: bool = False  # has a controlling terminal
    cgroup: str = ""  # /proc/PID/cgroup, unified hierarchy path
    exe_root: bool = True  # exe and its folder owned by root, not writable by the user
    exe_pkg: bool = True  # exe belongs to an installed package
    exe_id: str = ""  # identity of the exe file (inode and mtime), as hex
    cmd_hash: str = ""  # hash of the command line, as hex
    proc_reqs: int = 0  # requests this process made before this one
    # Labels: never features.
    label: int = 0  # 1 if the request is part of an attack
    family: str = "benign"
    episode: int = -1  # attack episode id, unique within a host


@dataclass
class Answered:
    """A request after the timeline: the user's answer and when it came."""

    req: Request
    outcome: str  # APPROVED, DENIED or TIMEOUT
    t_answer: float  # when the dongle gave its answer (host clock)
    reset_before: bool = False  # the dongle was power cycled before this request


@dataclass
class Host:
    """A synthetic machine and its user, as generators see it."""

    host: str  # machine id
    user: str
    uid: int
    home: str
    persona: str
    tz: int  # hours east of UTC
    files: dict = field(default_factory=dict)  # file class -> list of paths
    inodes: dict = field(default_factory=dict)  # path -> inode
    sizes: dict = field(default_factory=dict)  # path -> size
    ctimes: dict = field(default_factory=dict)  # path -> ctime
    profile_of: dict = field(default_factory=dict)  # path -> profile
    programs: dict = field(default_factory=dict)  # name -> Program
    next_pid: int = 2000

    def pid(self) -> int:
        self.next_pid += 1 + (self.next_pid * 7919) % 13
        if self.next_pid > 4_000_000:
            self.next_pid = 2000
        return self.next_pid

    def all_files(self):
        return [p for ps in self.files.values() for p in ps]


@dataclass
class Program:
    exe: str
    comm: str
    root: bool = True
    pkg: bool = True
    version: int = 0  # bumped on upgrades; part of exe_id
