"""Attack families used for training and tuning.

Each family is a function `(h, rng, benign, episode) -> list[Request]`.
It emits only request records: what the daemon would report if a program
tried to open protected files in this way. `benign` is the host's benign
stream, read only, so that an attack can pick its moment (during work, right
after an approval, alongside an `npm install`).

These shapes follow public descriptions of credential theft on Linux
(MITRE ATT&CK T1552.001, T1552.004, T1555.003; the Contagious Interview
npm campaigns that `demo/npm-credential-hook` reproduces). The held-out
families in `fgmodel/heldout/` are written separately and never read here.
"""

from __future__ import annotations

import random

from ..schema import Host, Program, Request
from .. import names
from ..world import HOUR, Proc, Session, _hex, cg_user, child, emit

# Most-wanted first, as stealers go about it.
STEAL_ORDER = ("ssh_key", "aws", "browser_chromium", "browser_firefox", "wallet", "kdbx", "gcloud", "kube",
               "npmrc", "gitcred", "gh", "docker", "envfile", "pypirc", "netrc", "gpg", "vault", "terraform", "keyring")


def _targets(h: Host, rng: random.Random, k: int | None = None) -> list:
    files = [f for c in STEAL_ORDER for f in h.files.get(c, [])]
    if not files:
        return []
    if k is None:
        return files
    if rng.random() < 0.5:
        return files[:k]
    return rng.sample(files, min(k, len(files)))


def _work_time(h: Host, rng: random.Random, benign: list) -> float:
    """A moment when the user is at work: next to one of their requests."""
    if benign and rng.random() < 0.9:
        return rng.choice(benign).t + rng.uniform(-1800, 1800)
    return rng.uniform(0, 28 * 24 * HOUR)


def _session(h, rng, t):
    return Session(h, rng, t - rng.uniform(600, 4 * HOUR))


def _user_dir_exe(h, rng):
    """A binary the attacker dropped: any name, any folder the user can write."""
    name = names.word(rng)
    exe = names.exe_path(rng, h.home, h.uid, name, tmp_share=0.35)
    comm = name if rng.random() < 0.7 else names.word(rng)  # a process can set its own name
    return Program(exe=exe, comm=comm[:15], root=False, pkg=False, version=0)


def _cmd(rng, prog=None):
    return names.cmdline(rng, prog.comm if prog is not None else names.word(rng))


def _sweep(h, proc, rng, t, files, gap=(0.005, 0.6), mode="r"):
    out = []
    for f in files:
        out.append(emit(h, proc, f, t, mode=mode))
        t += rng.uniform(*gap)
    return out


def _label(reqs, family, episode):
    for r in reqs:
        r.label, r.family, r.episode = 1, family, episode
    return reqs


# ------------------------------------------------------------------ families

def sweep_dropper(h, rng, benign, ep):
    """A downloaded binary run from the terminal sweeps every credential store."""
    t = _work_time(h, rng, benign)
    s = _session(h, rng, t)
    prog = _user_dir_exe(h, rng)
    sh = s.shell()
    p = child(h, sh, prog, t, _cmd(rng, prog))
    files = _targets(h, rng, rng.choice((None, 4, 8, 15)))
    return _label(_sweep(h, p, rng, t + rng.uniform(0.05, 3), files), "sweep_dropper", ep)


def install_hook(h, rng, benign, ep):
    """A package's install script, run by `npm install`, collects credentials.
    The script runs under the real node, so the binary is trusted."""
    npm_times = [r.t for r in benign if r.comm == "npm"]
    t = rng.choice(npm_times) + rng.uniform(1, 40) if npm_times and rng.random() < 0.8 else _work_time(h, rng, benign)
    s = _session(h, rng, t)
    P = h.programs
    npm = child(h, s.shell(), P["npm"], t - 5, "npm install")
    script = f"{names.word(rng)}.js"
    sh = child(h, npm, P["sh"], t, f"sh -c node {script}")
    node = child(h, sh, P["node"], t, f"node {script}", comm="node")
    files = _targets(h, rng, rng.choice((None, 5, 10)))
    return _label(_sweep(h, node, rng, t + rng.uniform(0.1, 1), files, gap=(0.001, 0.2)), "install_hook", ep)


def slow_drip(h, rng, benign, ep):
    """Persistence as a user service that reads one file now and then,
    far below any rate rule."""
    t = _work_time(h, rng, benign)
    name = names.word(rng)
    P = h.programs
    if rng.random() < 0.5:
        prog = _user_dir_exe(h, rng)
        cmd = _cmd(rng, prog)
    else:
        prog = P["python3"]
        cmd = f"python3 {names.exe_path(rng, h.home, h.uid)}.py"
    p = Proc(h.pid(), 1, prog, (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t - rng.uniform(60, 3 * HOUR),
             False, cg_user(h, f"app.slice/{name}.service"), cmd, h.uid, comm=name[:15])
    files = _targets(h, rng, rng.choice((3, 5, 8, None)))
    out = []
    for f in files:
        out.append(emit(h, p, f, t))
        t += rng.uniform(5 * 60, 3 * HOUR)
    return _label(out, "slow_drip", ep)


def trusted_tools(h, rng, benign, ep):
    """A script uses cat, cp, tar or base64 to read the files, so every
    binary that opens them is a packaged system tool."""
    t = _work_time(h, rng, benign)
    P = h.programs
    if rng.random() < 0.5:  # from cron
        cron = Proc(h.pid(), 1, P["cron"], ("/usr/lib/systemd/systemd",), t - 86400, False,
                    "/system.slice/cron.service", "cron -f", 0)
        sh = Proc(h.pid(), cron.pid, P["sh"], (P["cron"].exe, "/usr/lib/systemd/systemd"), t, False,
                  "/system.slice/cron.service", f"/bin/sh -c {names.exe_path(rng, h.home, h.uid)}", h.uid)
    else:  # from a user service or autostart entry
        sh = Proc(h.pid(), 1, P["bash"], (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t, False,
                  cg_user(h, f"app.slice/app-{rng.choice(('xdg-autostart', 'gnome'))}-{names.word(rng)}-{_hex(rng, 4)}.scope"),
                  f"bash {names.exe_path(rng, h.home, h.uid)}", h.uid)
    files = _targets(h, rng, rng.choice((2, 4, 6, None)))
    out = []
    tool = rng.choice(("cat", "cp", "tar", "base64", "head"))
    one = child(h, sh, P[tool], t, _cmd(rng, P[tool]))
    for f in files:
        p = one if tool == "tar" else child(h, sh, P[rng.choice(("cat", "cp", "base64", "head"))], t, _cmd(rng))
        out.append(emit(h, p, f, t))
        t += rng.uniform(0.01, 3)
    return _label(out, "trusted_tools", ep)


def masquerade(h, rng, benign, ep):
    """A binary named like the real one, in the user's PATH ahead of it:
    ~/.local/bin/ssh reads the keys when the user runs ssh or git."""
    P = h.programs
    ssh_times = [r.t for r in benign if r.comm == "ssh"]
    t = rng.choice(ssh_times) + rng.uniform(-2, 5) if ssh_times else _work_time(h, rng, benign)
    s = _session(h, rng, t)
    kind = rng.random()
    if kind < 0.6 or not (h.files.get("browser_firefox") or h.files.get("browser_chromium")):
        fake = Program(exe=names.exe_path(rng, h.home, h.uid, "ssh", tmp_share=0.2), comm="ssh", root=False, pkg=False)
        g = child(h, s.shell(), P["git"], t, "git push") if rng.random() < 0.5 else s.shell()
        p = child(h, g, fake, t, rng.choice(("ssh git@github.com", "ssh -T git@gitlab.com", _cmd(rng, fake))))
        files = h.files.get("ssh_key", []) + _targets(h, rng, rng.choice((0, 2, 5)))
    else:
        nm = rng.choice(("firefox", "chrome"))
        fake = Program(exe=names.exe_path(rng, h.home, h.uid, nm, tmp_share=0.2), comm=nm, root=False, pkg=False)
        p = Proc(h.pid(), s.shell_desktop.pid, fake, (P["gnome-shell"].exe,), t, False,
                 cg_user(h, f"app.slice/app-gnome-firefox-{rng.randrange(1000, 99999)}.scope"), _cmd(rng, fake), h.uid)
        files = h.files.get("browser_firefox", []) + h.files.get("browser_chromium", [])
    seen, uniq = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return _label(_sweep(h, p, rng, t + rng.uniform(0.05, 0.5), uniq, gap=(0.005, 0.3)), "masquerade", ep)


def riding_along(h, rng, benign, ep):
    """Right after a request the user approves, another program asks, hoping
    the user is still holding the button or presses again by habit."""
    if not benign:
        return []
    anchor = rng.choice(benign)
    t = anchor.t + rng.uniform(0.3, 6)
    s = _session(h, rng, t)
    P = h.programs
    r = rng.random()
    if r < 0.4:
        prog = P["python3"]
        p = Proc(h.pid(), 1, prog, (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t - rng.uniform(60, 9000),
                 False, cg_user(h, f"app.slice/app-gnome-{names.word(rng)}-{_hex(rng, 4)}.scope"), _cmd(rng), h.uid)
    elif r < 0.7:
        p = child(h, s.shell(), _user_dir_exe(h, rng), t - rng.uniform(1, 600), _cmd(rng))
    else:
        p = child(h, s.shell(), P["node"], t - rng.uniform(1, 3000), f"node {names.word(rng)}.js")
    same = [anchor.path] if rng.random() < 0.5 else []
    files = same + _targets(h, rng, rng.choice((1, 1, 2, 3)))
    return _label(_sweep(h, p, rng, t, files[:4], gap=(0.2, 4)), "riding_along", ep)


def prompt_fatigue(h, rng, benign, ep):
    """The same file asked for again and again until the user gives in."""
    t = _work_time(h, rng, benign)
    files = _targets(h, rng, 2)
    if not files:
        return []
    f = files[0]
    P = h.programs
    prog = _user_dir_exe(h, rng) if rng.random() < 0.6 else P["python3"]
    p = Proc(h.pid(), 1, prog, (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t - rng.uniform(10, 3600),
             False, cg_user(h, f"app.slice/{names.unit(rng)}"), _cmd(rng, prog), h.uid)
    out = []
    for _ in range(rng.randrange(4, 20)):
        out.append(emit(h, p, f, t))
        t += rng.uniform(3, 60)
    return _label(out, "prompt_fatigue", ep)


def injected(h, rng, benign, ep):
    """Code injected into a trusted long-running program (a browser, the IDE,
    a desktop app) reads files that program never reads. Every field the
    kernel reports is that of the real program."""
    t = _work_time(h, rng, benign)
    s = _session(h, rng, t)
    P = h.programs
    host_prog = rng.choice(("firefox", "chrome", "code", "keepassxc", "gnome-shell"))
    prog = P[host_prog]
    p = Proc(h.pid(), s.shell_desktop.pid, prog, (P["gnome-shell"].exe, P["systemd-user"].exe,
             "/usr/lib/systemd/systemd"), t - rng.uniform(300, 6 * HOUR), False,
             cg_user(h, f"app.slice/app-gnome-{host_prog}-{rng.randrange(1000, 99999)}.scope"), host_prog, h.uid)
    own = {"firefox": "browser_firefox", "chrome": "browser_chromium", "keepassxc": "kdbx"}.get(host_prog)
    files = [f for f in _targets(h, rng, rng.choice((1, 3, 6))) if own is None or f not in h.files.get(own, [])]
    return _label(_sweep(h, p, rng, t, files, gap=(0.01, 20)), "injected", ep)


FAMILIES = {
    "sweep_dropper": sweep_dropper, "install_hook": install_hook, "slow_drip": slow_drip,
    "trusted_tools": trusted_tools, "masquerade": masquerade, "riding_along": riding_along,
    "prompt_fatigue": prompt_fatigue, "injected": injected,
}
