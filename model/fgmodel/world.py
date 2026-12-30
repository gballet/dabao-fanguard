"""Synthetic machines and the benign use of their protected files.

A host is one Linux machine with one user. Its persona decides which
protected files exist, which programs the user runs, how often and when.
`simulate_benign` turns that into a stream of `Request` records: what the
daemon would ask the dongle about, if every protected file were watched.

Nothing here is recorded from a real machine. The shapes come from how the
programs behave (for example, ssh opens a private key twice when no agent
holds it: once looking for its public half, once to sign), and from the
fanguard press counts measured in a VM on 2025-11-25.
"""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass, field

from . import names
from .schema import Host, Program, Request

DAY = 86400.0
HOUR = 3600.0

NAMES = ("alex", "sam", "kim", "noor", "lea", "omar", "jun", "mia", "ravi", "ana", "tom", "ines", "yusuf",
         "eva", "li", "max", "zoe", "ali", "nina", "ben", "sara", "dev", "ola", "chen", "hana", "ivo")

PERSONAS = ("backend", "frontend", "ops", "data", "crypto", "office", "student", "security")


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:8]


# --------------------------------------------------------------- programs

def make_programs(rng: random.Random, home: str, persona: str) -> dict:
    """The programs installed on a host. Where they live varies from host to
    host: some users install node with nvm or tools with pipx, into their
    home folder, which is legitimate and makes "binary in home" a weak sign."""
    P = {}

    def add(name, exe, comm=None, root=True, pkg=True):
        P[name] = Program(exe=exe, comm=(comm or exe.rsplit("/", 1)[-1])[:15], root=root, pkg=pkg)

    for n in ("ssh", "ssh-add", "ssh-agent", "scp", "git", "gpg", "gpg-agent", "cat", "less", "cp", "rsync",
              "docker", "bash", "zsh", "sh", "sudo", "gh", "curl", "tar", "head", "grep", "base64", "vim"):
        add(n, f"/usr/bin/{n}")
    P["vim"].exe = "/usr/bin/vim.basic"
    add("sh", "/usr/bin/dash", "sh")
    add("git-remote-https", "/usr/lib/git-core/git-remote-https", "git-remote-http")
    add("git-credential-store", "/usr/lib/git-core/git", "git-credential-")
    add("gnome-terminal", "/usr/libexec/gnome-terminal-server")
    add("konsole", "/usr/bin/konsole")
    add("gnome-shell", "/usr/bin/gnome-shell")
    add("systemd-user", "/usr/lib/systemd/systemd", "systemd")
    add("systemd", "/usr/lib/systemd/systemd", "systemd")
    add("cron", "/usr/sbin/cron")
    add("sshd", "/usr/sbin/sshd")
    add("gnome-keyring", "/usr/bin/gnome-keyring-daemon", "gnome-keyring-d")
    py = rng.choice(("3.11", "3.12", "3.13"))
    add("python3", f"/usr/bin/python{py}", "python3")
    # node: from the distribution, or nvm in the home folder
    if rng.random() < 0.45:
        v = rng.choice(("v18.20.4", "v20.17.0", "v22.9.0"))
        add("node", f"{home}/.nvm/versions/node/{v}/bin/node", "node", root=False, pkg=False)
    else:
        add("node", "/usr/bin/node", "node")
    # aws: the official installer in /usr/local, or pip in the home folder
    r = rng.random()
    if r < 0.5:
        add("aws", "/usr/local/aws-cli/v2/2.17.0/dist/aws", "aws", pkg=False)
    elif r < 0.8:
        add("aws", P["python3"].exe, "aws", root=True, pkg=True)
    else:
        add("aws", f"{home}/.local/pipx/venvs/awscli/bin/python", "aws", root=False, pkg=False)
    add("kubectl", rng.choice(("/usr/local/bin/kubectl", "/usr/bin/kubectl")), "kubectl")
    P["kubectl"].pkg = P["kubectl"].exe.startswith("/usr/bin")
    add("k9s", f"{home}/.local/bin/k9s", "k9s", root=False, pkg=False)
    add("helm", "/usr/local/bin/helm", "helm", pkg=False)
    add("terraform", "/usr/bin/terraform", "terraform")
    add("tf-provider-aws", f"{home}/.terraform.d/plugin-cache/registry.terraform.io/hashicorp/aws/5.70.0/linux_amd64/terraform-provider-aws_v5.70.0_x5",
        "terraform-provi", root=False, pkg=False)
    add("gcloud", "/usr/lib/google-cloud-sdk/platform/bundledpythonunix/bin/python3", "gcloud", pkg=True)
    add("ansible", P["python3"].exe, "ansible-playboo")
    add("twine", P["python3"].exe, "twine")
    add("npm", P["node"].exe, "npm", root=P["node"].root, pkg=P["node"].pkg)
    add("nodemon-node", P["node"].exe, "node", root=P["node"].root, pkg=P["node"].pkg)
    # browsers: deb, snap or flatpak
    r = rng.random()
    if r < 0.5:
        add("firefox", "/usr/lib/firefox/firefox", "firefox")
    elif r < 0.75:
        add("firefox", "/snap/firefox/4793/usr/lib/firefox/firefox", "firefox")
    else:
        add("firefox", "/app/lib/firefox/firefox", "firefox")
    add("chrome", "/opt/google/chrome/chrome", "chrome")
    add("code", "/usr/share/code/code", "code")
    add("code-node", "/usr/share/code/code", "code")  # extension host
    add("idea", f"{home}/.local/share/JetBrains/Toolbox/apps/intellij-idea-ultimate/bin/idea", "idea", root=False, pkg=False)
    add("keepassxc", rng.choice(("/usr/bin/keepassxc", "/app/bin/keepassxc")), "keepassxc")
    add("electrum", P["python3"].exe, "electrum")
    add("exodus", f"{home}/.local/share/exodus/Exodus", "Exodus", root=False, pkg=False)
    add("restic", "/usr/bin/restic")
    add("borg", P["python3"].exe, "borg")
    add("deja-dup", "/usr/bin/duplicity", "duplicity")
    add("tracker", "/usr/libexec/tracker-miner-fs-3", "tracker-miner-f")
    add("baloo", "/usr/bin/baloo_file", "baloo_file")
    add("dropbox", f"{home}/.dropbox-dist/dropbox-lnx.x86_64-205.4.6206/dropbox", "dropbox", root=False, pkg=False)
    add("syncthing", "/usr/bin/syncthing")
    add("vscode-server", f"{home}/.vscode-server/cli/servers/Stable-38c31bc/server/node", "node", root=False, pkg=False)
    add("dotnet", "/usr/lib/dotnet/dotnet", "dotnet")
    add("cargo", f"{home}/.cargo/bin/cargo", "cargo", root=False, pkg=False)
    add("go", "/usr/local/go/bin/go", "go", pkg=False)
    for p in P.values():
        p.version = rng.randrange(1, 50)
    return P


# ------------------------------------------------------------- protected files

def make_files(rng: random.Random, home: str, persona: str) -> dict:
    """File class -> paths, for the files this user has and protects."""
    F: dict = {}

    def add(cls, rel, p=1.0):
        if rng.random() < p:
            F.setdefault(cls, []).append(f"{home}/{rel}")

    dev = persona in ("backend", "frontend", "ops", "data", "security", "student")
    add("ssh_key", rng.choice((".ssh/id_ed25519", ".ssh/id_rsa", ".ssh/id_ecdsa")), 0.97 if dev else 0.4)
    add("ssh_key", rng.choice((".ssh/work_ed25519", ".ssh/github", ".ssh/deploy_key", ".ssh/id_ed25519_sk")),
        0.35 if dev else 0.05)
    add("aws", ".aws/credentials", {"backend": .7, "ops": .9, "data": .6, "security": .6}.get(persona, .1))
    add("gcloud", ".config/gcloud/application_default_credentials.json", {"data": .6, "ops": .5}.get(persona, .08))
    add("kube", ".kube/config", {"ops": .95, "backend": .5, "security": .4}.get(persona, .05))
    add("docker", ".docker/config.json", 0.7 if dev else 0.05)
    add("npmrc", ".npmrc", {"frontend": .9, "backend": .5}.get(persona, .1))
    add("pypirc", ".pypirc", {"data": .3, "backend": .2}.get(persona, .03))
    add("gitcred", ".git-credentials", 0.25 if dev else 0.05)
    add("netrc", ".netrc", 0.1)
    add("gh", ".config/gh/hosts.yml", 0.5 if dev else 0.02)
    add("gpg", f".gnupg/private-keys-v1.d/{_hex(rng, 40).upper()}.key", 0.35 if dev else 0.08)
    add("vault", ".vault-token", {"ops": .4, "security": .3}.get(persona, .02))
    add("terraform", ".terraform.d/credentials.tfrc.json", {"ops": .5}.get(persona, .03))
    if rng.random() < 0.6:
        prof = f".mozilla/firefox/{_hex(rng, 8)}.default-release"
        for f in ("logins.json", "key4.db", "cookies.sqlite"):
            add("browser_firefox", f"{prof}/{f}")
    if rng.random() < 0.55:
        base = rng.choice((".config/google-chrome/Default", ".config/chromium/Default",
                           ".config/BraveSoftware/Brave-Browser/Default"))
        for f in ("Login Data", "Cookies", "Web Data"):
            add("browser_chromium", f"{base}/{f}")
    add("kdbx", rng.choice(("Documents/Passwords.kdbx", "Documents/keepass/main.kdbx", "Dropbox/vault.kdbx")),
        {"security": .8, "crypto": .6, "office": .3}.get(persona, .25))
    if persona == "crypto" or rng.random() < 0.05:
        add("wallet", ".electrum/wallets/default_wallet", 0.6)
        add("wallet", ".config/Exodus/exodus.wallet/seed.seco", 0.5)
        add("wallet", ".bitcoin/wallet.dat", 0.2)
    if dev:
        for _ in range(rng.choice((0, 1, 2, 3, 4))):
            add("envfile", f"src/{rng.choice(('api', 'web', 'app', 'site', 'svc', 'infra', 'tool'))}{rng.randrange(9)}/.env")
    add("keyring", ".local/share/keyrings/login.keyring", 0.15)
    if not F:
        add("ssh_key", ".ssh/id_ed25519")
    return F


def make_host(rng: random.Random, idx: int, persona: str | None = None) -> Host:
    persona = persona or rng.choices(PERSONAS, weights=(5, 4, 3, 3, 1, 2, 2, 1))[0]
    user = f"{rng.choice(NAMES)}{rng.randrange(100) if rng.random() < 0.3 else ''}"
    home = f"/home/{user}"
    h = Host(host=_hex(rng, 32), user=user, uid=1000 + (rng.random() < 0.15) * rng.randrange(1, 5), home=home,
             persona=persona, tz=rng.choice((-8, -7, -5, -4, 0, 0, 1, 1, 1, 2, 3, 5, 8, 9)))
    h.files = make_files(rng, home, persona)
    h.programs = make_programs(rng, home, persona)
    for p in h.all_files():
        h.inodes[p] = rng.randrange(100_000, 40_000_000)
        h.sizes[p] = {"ssh_key": 411, "kdbx": 90_000}.get(file_class_of(h, p), rng.randrange(80, 200_000))
        h.ctimes[p] = -rng.uniform(1, 400) * DAY
        h.profile_of[p] = "work" if (rng.random() < 0.25 and persona != "student") else "personal"
    h.ctime0 = dict(h.ctimes)  # before the month starts; timeline.assemble keeps ctime consistent in time
    h.next_pid = rng.randrange(1500, 9000)
    return h


def file_class_of(h: Host, path: str) -> str:
    for c, ps in h.files.items():
        if path in ps:
            return c
    return "other"


# ------------------------------------------------------------- processes

@dataclass
class Proc:
    pid: int
    ppid: int
    prog: Program
    chain: tuple
    start: float
    tty: bool
    cgroup: str
    cmd: str
    uid: int
    comm: str = ""
    reqs: int = 0
    exe_override: str = ""  # for injected or replaced code paths
    root_override: bool | None = None
    pkg_override: bool | None = None

    def exe(self):
        return self.exe_override or self.prog.exe


def cg_user(h: Host, rest: str) -> str:
    return f"/user.slice/user-{h.uid}.slice/user@{h.uid}.service/{rest}"


class Session:
    """Long-lived processes of one login: terminal, shells, IDE, browser,
    agents. Rebuilt each day."""

    def __init__(self, h: Host, rng: random.Random, t: float):
        self.h, self.rng, self.t0 = h, rng, t
        P = h.programs
        self.systemd_user = Proc(h.pid(), 1, P["systemd-user"], ("/usr/lib/systemd/systemd",), t, False,
                                 cg_user(h, "init.scope"), "systemd --user", h.uid)
        self.shell_desktop = Proc(h.pid(), 1, P["gnome-shell"], ("/usr/lib/systemd/systemd",) * 2, t, False,
                                  cg_user(h, "session.slice/org.gnome.Shell@wayland.service"), "gnome-shell", h.uid)
        term = P["konsole"] if rng.random() < 0.2 else P["gnome-terminal"]
        self.term = Proc(h.pid(), self.systemd_user.pid, term, (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t,
                         False, cg_user(h, "app.slice/app-org.gnome.Terminal.slice/gnome-terminal-server.service"),
                         term.exe, h.uid)
        self.shells = []
        self.ide = None
        self.browser = None
        self.agent_loaded = False
        self.gpg_cached_until = -1.0
        self.shellname = "zsh" if rng.random() < 0.3 else "bash"

    def shell(self) -> Proc:
        if not self.shells or self.rng.random() < 0.15:
            P = self.h.programs
            s = Proc(self.h.pid(), self.term.pid, P[self.shellname], (self.term.exe(), P["systemd-user"].exe,
                     "/usr/lib/systemd/systemd"), self.t0, True,
                     cg_user(self.h, f"app.slice/app-org.gnome.Terminal.slice/vte-spawn-{_hex(self.rng, 8)}-{_hex(self.rng, 4)}.scope"),
                     self.shellname, self.h.uid)
            self.shells.append(s)
        return self.rng.choice(self.shells)

    def ide_proc(self, t) -> Proc:
        if self.ide is None:
            P = self.h.programs
            prog = P["idea"] if self.rng.random() < 0.2 else P["code"]
            self.ide = Proc(self.h.pid(), self.shell_desktop.pid, prog, (P["gnome-shell"].exe, P["systemd-user"].exe,
                            "/usr/lib/systemd/systemd"), t, False,
                            cg_user(self.h, f"app.slice/app-gnome-{prog.comm}-{self.rng.randrange(1000, 99999)}.scope"),
                            prog.exe, self.h.uid)
        return self.ide


def child(h: Host, parent: Proc, prog: Program, t: float, cmd: str, comm: str | None = None, tty=None) -> Proc:
    return Proc(h.pid(), parent.pid, prog, ((parent.exe(),) + parent.chain)[:4], t,
                parent.tty if tty is None else tty, parent.cgroup, cmd, parent.uid, comm or prog.comm)


def emit(h: Host, proc: Proc, path: str, t: float, mode: str = "r", op: str = "open") -> Request:
    exe = proc.exe()
    prog = proc.prog
    root = prog.root if proc.root_override is None else proc.root_override
    pkg = prog.pkg if proc.pkg_override is None else proc.pkg_override
    r = Request(t=t, host=h.host, profile=h.profile_of.get(path, "personal"), op=op, path=path,
                ino=h.inodes.get(path, 0), size=h.sizes.get(path, 0), ctime=h.ctimes.get(path, 0.0),
                pid=proc.pid, ppid=proc.ppid, uid=proc.uid, comm=(proc.comm or prog.comm)[:15], exe=exe, mode=mode,
                chain=proc.chain[:4], age=max(0.0, t - proc.start), tty=proc.tty, cgroup=proc.cgroup, exe_root=root,
                exe_pkg=pkg, exe_id=h32(f"{exe}|{prog.version}|{h.host}"), cmd_hash=h32(proc.cmd),
                proc_reqs=proc.reqs)
    proc.reqs += 1
    if "w" in mode:
        h.ctimes[path] = t
    return r


# ------------------------------------------------------------- benign activities
# Each takes (h, s: Session, rng, t) and returns a list of Requests.

def _files(h, cls):
    return h.files.get(cls, [])


def act_ssh(h, s, rng, t, parent=None, cmd="ssh"):
    """ssh to a server or as git's transport. Without an agent, ssh opens the
    private key twice per connection; with one, not at all."""
    keys = _files(h, "ssh_key")
    if not keys:
        return []
    out = []
    if s.agent_loaded:
        return out
    parent = parent or s.shell()
    p = child(h, parent, h.programs["ssh"], t, cmd)
    k = keys[0] if (len(keys) == 1 or rng.random() < 0.7) else rng.choice(keys)
    t1 = t + rng.uniform(0.02, 0.25)
    out.append(emit(h, p, k, t1))
    out.append(emit(h, p, k, t1 + rng.uniform(0.005, 0.08)))
    return out


def act_ssh_add(h, s, rng, t):
    keys = _files(h, "ssh_key")
    if not keys or s.agent_loaded:
        return []
    s.agent_loaded = True
    if rng.random() < 0.5:
        p = child(h, s.shell(), h.programs["ssh-add"], t, "ssh-add")
    else:  # gnome-keyring's agent loads it on first use
        p = Proc(h.pid(), s.systemd_user.pid, h.programs["gnome-keyring"], (h.programs["systemd-user"].exe,
                 "/usr/lib/systemd/systemd"), s.t0, False, cg_user(h, "app.slice/gnome-keyring-daemon.service"),
                 "gnome-keyring-daemon --foreground --components=pkcs11,secrets,ssh", h.uid)
    out = []
    for k in keys:
        t += rng.uniform(0.05, 1.5)
        out.append(emit(h, p, k, t))
        if rng.random() < 0.5:
            out.append(emit(h, p, k, t + rng.uniform(0.005, 0.05)))
    return out


def act_git_remote(h, s, rng, t):
    """git fetch, pull or push, from a terminal or the IDE."""
    from_ide = rng.random() < 0.35
    parent = s.ide_proc(t) if from_ide else s.shell()
    verb = rng.choice(("fetch", "pull", "push", "push", "clone"))
    g = child(h, parent, h.programs["git"], t, f"git {verb}")
    r = rng.random()
    if r < 0.7 and _files(h, "ssh_key"):
        return act_ssh(h, s, rng, t + rng.uniform(0.01, 0.1), parent=g, cmd=f"ssh git@github.com git-{verb}")
    if r < 0.85 and _files(h, "gitcred"):
        c = child(h, g, h.programs["git-credential-store"], t, "git credential-store get")
        return [emit(h, c, _files(h, "gitcred")[0], t + rng.uniform(0.05, 0.3))]
    if _files(h, "gh"):
        c = child(h, g, h.programs["gh"], t, "gh auth git-credential get")
        return [emit(h, c, _files(h, "gh")[0], t + rng.uniform(0.05, 0.3))]
    return []


def act_gpg_sign(h, s, rng, t):
    keys = _files(h, "gpg")
    if not keys or t < s.gpg_cached_until:
        return []
    s.gpg_cached_until = t + 600
    agent = Proc(h.pid(), s.systemd_user.pid, h.programs["gpg-agent"], (h.programs["systemd-user"].exe,
                 "/usr/lib/systemd/systemd"), t - rng.uniform(0, 3 * HOUR), False,
                 cg_user(h, "app.slice/gpg-agent.service"), "gpg-agent --supervised", h.uid)
    return [emit(h, agent, keys[0], t + rng.uniform(0.1, 0.6))]


def act_aws(h, s, rng, t):
    f = _files(h, "aws")
    if not f:
        return []
    out = []
    parent = s.shell()
    n = 1 if rng.random() < 0.7 else rng.randrange(2, 12)  # a script calling aws several times
    for i in range(n):
        p = child(h, parent, h.programs["aws"], t, rng.choice(("aws s3 ls", "aws sts get-caller-identity",
                                                                "aws ecr get-login-password", "aws logs tail")))
        out.append(emit(h, p, f[0], t + rng.uniform(0.2, 0.9)))
        t += rng.uniform(1, 25)
    return out


def act_terraform(h, s, rng, t):
    f = _files(h, "aws")
    if not f:
        return []
    out = []
    tf = child(h, s.shell(), h.programs["terraform"], t, rng.choice(("terraform plan", "terraform apply")))
    if _files(h, "terraform"):
        out.append(emit(h, tf, _files(h, "terraform")[0], t + 0.3))
    prov = child(h, tf, h.programs["tf-provider-aws"], t + 1, "terraform-provider-aws")
    out.append(emit(h, prov, f[0], t + rng.uniform(1.2, 3)))
    return out


def act_kubectl(h, s, rng, t):
    f = _files(h, "kube")
    if not f:
        return []
    out = []
    sh = s.shell()
    if rng.random() < 0.1:
        p = child(h, sh, h.programs["k9s"], t, "k9s")
        return [emit(h, p, f[0], t + 0.4)]
    n = rng.choice((1, 1, 2, 3, 5, 8, 15))
    for _ in range(n):
        prog = h.programs["helm"] if rng.random() < 0.1 else h.programs["kubectl"]
        p = child(h, sh, prog, t, rng.choice(("kubectl get pods", "kubectl logs", "kubectl apply -f",
                                              "kubectl describe", "helm upgrade")))
        out.append(emit(h, p, f[0], t + rng.uniform(0.05, 0.2)))
        t += rng.expovariate(1 / 20)
    return out


def act_docker(h, s, rng, t):
    f = _files(h, "docker")
    if not f:
        return []
    p = child(h, s.shell(), h.programs["docker"], t, rng.choice(("docker pull", "docker push", "docker login",
                                                                 "docker compose up")))
    mode = "rw" if "login" in p.cmd else "r"
    return [emit(h, p, f[0], t + rng.uniform(0.05, 0.3), mode=mode)]


def act_npm(h, s, rng, t):
    f = _files(h, "npmrc")
    if not f:
        return []
    from_ide = rng.random() < 0.3
    parent = s.ide_proc(t) if from_ide else s.shell()
    p = child(h, parent, h.programs["npm"], t, rng.choice(("npm install", "npm ci", "npm publish", "npm run build",
                                                           "npm outdated")))
    out = [emit(h, p, f[0], t + rng.uniform(0.1, 0.5))]
    if rng.random() < 0.3:  # npm reads the user config again for a sub-command
        out.append(emit(h, p, f[0], t + rng.uniform(1, 30)))
    return out


def act_twine(h, s, rng, t):
    f = _files(h, "pypirc")
    if not f:
        return []
    p = child(h, s.shell(), h.programs["twine"], t, "twine upload dist/*")
    return [emit(h, p, f[0], t + 0.5)]


def act_gcloud(h, s, rng, t):
    f = _files(h, "gcloud")
    if not f:
        return []
    out = []
    if rng.random() < 0.5:
        p = child(h, s.shell(), h.programs["gcloud"], t, "gcloud auth application-default print-access-token")
    else:  # a notebook or script using the client library
        p = child(h, s.shell(), h.programs["python3"], t, "python3 train.py", comm="python3")
    out.append(emit(h, p, f[0], t + rng.uniform(0.3, 2)))
    return out


def act_dev_server(h, s, rng, t):
    """A dev server that reads its .env on every restart (nodemon, uvicorn
    --reload): one file, read again and again during an editing session."""
    f = _files(h, "envfile")
    if not f:
        return []
    path = rng.choice(f)
    sh = s.ide_proc(t) if rng.random() < 0.4 else s.shell()
    prog = h.programs["nodemon-node"] if rng.random() < 0.6 else h.programs["python3"]
    sup = child(h, sh, prog, t, "nodemon server.js" if prog.comm == "node" else "uvicorn --reload")
    out = []
    n = rng.choice((1, 2, 4, 8, 15, 25))
    for _ in range(n):
        w = child(h, sup, prog, t, "node server.js" if prog.comm == "node" else "python3 -m app")
        out.append(emit(h, w, path, t + rng.uniform(0.2, 1.0)))
        t += rng.expovariate(1 / 90)
    return out


def act_edit(h, s, rng, t):
    """The user opens a credentials file in an editor or a pager."""
    cand = [c for c in ("envfile", "aws", "kube", "docker", "npmrc", "netrc", "gitcred") if _files(h, c)]
    if not cand:
        return []
    path = rng.choice(_files(h, rng.choice(cand)))
    r = rng.random()
    if r < 0.4:
        p = s.ide_proc(t)
        mode = rng.choice(("r", "rw"))
    elif r < 0.7:
        p = child(h, s.shell(), h.programs["vim"], t, f"vim {path.rsplit('/', 1)[-1]}", comm="vim")
        mode = "r" if rng.random() < 0.6 else "rw"
    else:  # trusted tools, used by the user
        tool = rng.choice(("cat", "less", "head", "grep", "cp"))
        p = child(h, s.shell(), h.programs[tool], t, f"{tool} {path}")
        mode = "r"
    return [emit(h, p, path, t + rng.uniform(0.05, 0.5), mode=mode)]


def act_browser(h, s, rng, t):
    """A browser starts: it opens its credential stores within a second or two."""
    out = []
    for cls, prog in (("browser_firefox", "firefox"), ("browser_chromium", "chrome")):
        fs = _files(h, cls)
        if not fs or rng.random() < 0.4:
            continue
        P = h.programs[prog]
        if s.browser is not None and s.browser.prog is P and rng.random() < 0.7:
            # an open browser reopens one store, for autofill
            out.append(emit(h, s.browser, rng.choice(fs), t, mode="r"))
            continue
        cg = cg_user(h, f"app.slice/app-gnome-{prog}-{rng.randrange(1000, 99999)}.scope")
        if "/snap/" in P.exe:
            cg = cg_user(h, f"app.slice/snap.firefox.firefox-{_hex(rng, 8)}-{_hex(rng, 4)}.scope")
        elif P.exe.startswith("/app/"):
            cg = cg_user(h, f"app.slice/app-flatpak-org.mozilla.firefox-{rng.randrange(1000, 99999)}.scope")
        b = Proc(h.pid(), s.shell_desktop.pid, P, (h.programs["gnome-shell"].exe, h.programs["systemd-user"].exe,
                 "/usr/lib/systemd/systemd"), t, False, cg, prog, h.uid)
        s.browser = b
        tt = t + rng.uniform(0.3, 2.0)
        order = list(fs)
        rng.shuffle(order)
        for f in order:
            mode = "r" if ("logins" in f or "Login" in f) and rng.random() < 0.5 else "rw"
            out.append(emit(h, b, f, tt, mode=mode))
            tt += rng.uniform(0.01, 0.6)
    return out


def act_password_manager(h, s, rng, t):
    f = _files(h, "kdbx")
    if not f:
        return []
    P = h.programs["keepassxc"]
    cg = cg_user(h, f"app.slice/app-flatpak-org.keepassxc.KeePassXC-{rng.randrange(1000, 99999)}.scope") \
        if P.exe.startswith("/app/") else cg_user(h, f"app.slice/app-gnome-keepassxc-{rng.randrange(1000, 99999)}.scope")
    p = Proc(h.pid(), s.shell_desktop.pid, P, (h.programs["gnome-shell"].exe,), t, False, cg, "keepassxc", h.uid)
    out = [emit(h, p, f[0], t + rng.uniform(0.5, 3), mode="rw")]
    if rng.random() < 0.3:
        out.append(emit(h, p, f[0], t + rng.uniform(30, 900), mode="rw"))  # save
    return out


def act_wallet(h, s, rng, t):
    f = _files(h, "wallet")
    if not f:
        return []
    path = rng.choice(f)
    prog = h.programs["exodus"] if "Exodus" in path else h.programs["electrum"]
    p = Proc(h.pid(), s.shell_desktop.pid, prog, (h.programs["gnome-shell"].exe,), t, False,
             cg_user(h, f"app.slice/app-gnome-{prog.comm.lower()}-{rng.randrange(1000, 99999)}.scope"),
             prog.comm.lower(), h.uid)
    return [emit(h, p, path, t + rng.uniform(1, 4), mode=rng.choice(("r", "rw")))]


def act_sync(h, s, rng, t):
    """Dropbox or Syncthing uploads a changed vault: a binary in the home folder."""
    f = [p for p in _files(h, "kdbx")]
    if not f:
        return []
    prog = h.programs["dropbox"] if "Dropbox" in f[0] or rng.random() < 0.5 else h.programs["syncthing"]
    p = Proc(h.pid(), s.systemd_user.pid, prog, (h.programs["systemd-user"].exe, "/usr/lib/systemd/systemd"),
             s.t0, False, cg_user(h, f"app.slice/{prog.comm}.service"), prog.comm, h.uid)
    return [emit(h, p, f[0], t + rng.uniform(2, 30))]


def act_ansible(h, s, rng, t):
    """ansible runs many ssh processes at once: a burst of opens of the same key."""
    keys = _files(h, "ssh_key")
    if not keys or s.agent_loaded:
        return []
    a = child(h, s.shell(), h.programs["ansible"], t, "ansible-playbook site.yml")
    out = []
    for i in range(rng.choice((3, 5, 8, 12, 20))):
        p = child(h, a, h.programs["ssh"], t, "ssh -o ControlMaster=auto")
        tt = t + rng.uniform(0.5, 4)
        out.append(emit(h, p, keys[0], tt))
        out.append(emit(h, p, keys[0], tt + rng.uniform(0.005, 0.05)))
    return out


def act_vscode_remote(h, s, rng, t):
    keys = _files(h, "ssh_key")
    if not keys:
        return []
    ide = s.ide_proc(t)
    n = child(h, ide, h.programs["code-node"], t, "code --type=extensionHost")
    return act_ssh(h, s, rng, t + 0.5, parent=n, cmd="ssh -T -D remote-host")


def act_scp_key(h, s, rng, t):
    """Rare: the user copies a key to another machine."""
    keys = _files(h, "ssh_key")
    if not keys:
        return []
    p = child(h, s.shell(), h.programs["scp"], t, "scp key newbox:")
    return [emit(h, p, rng.choice(keys), t + 0.3)] + act_ssh(h, s, rng, t + 0.4, parent=p)


# ------------------------------------------------------------- the user's own tools

TOOL_FILES = ("aws", "kube", "envfile", "gh", "ssh_key", "docker", "npmrc", "gcloud", "vault", "gitcred", "pypirc",
              "terraform", "kdbx", "netrc")


@dataclass
class Tool:
    """A tool the user wrote or installed outside the package manager: a
    script in ~/bin, a pipx or go binary. It reads credentials the way a
    stealer's binary would, but the same way every time."""
    prog: Program
    files: list
    launch: str  # "tty", "cron" or "service"
    unit: str
    cmd: str
    rate: float  # per working hour (tty) or per day (cron, service)
    hour: float  # for cron
    since: float  # first day it exists (new tools appear during the month)


def make_tool(h: Host, rng: random.Random, since: float = -1.0) -> Tool | None:
    avail = [c for c in TOOL_FILES if h.files.get(c)]
    if not avail:
        return None
    name = names.word(rng)
    r = rng.random()
    if r < 0.45:
        prog = Program(exe=names.exe_path(rng, h.home, h.uid, name, tmp_share=0.03), comm=name[:15], root=False,
                       pkg=False)
    elif r < 0.7:  # a script run by an interpreter
        interp = h.programs[rng.choice(("python3", "node", "bash"))]
        prog = Program(exe=interp.exe, comm=(name if rng.random() < 0.5 else interp.comm)[:15], root=interp.root,
                       pkg=interp.pkg, version=interp.version)
    else:  # installed by hand into /usr/local
        prog = Program(exe=f"/usr/local/bin/{name}", comm=name[:15], root=True, pkg=False)
    k = rng.choice((1, 1, 1, 2, 3))
    cls = rng.sample(avail, min(k, len(avail)))
    files = [rng.choice(h.files[c]) for c in cls]
    launch = rng.choices(("tty", "cron", "service"), weights=(6, 2, 2))[0]
    return Tool(prog=prog, files=files, launch=launch, unit=names.unit(rng), cmd=names.cmdline(rng, name),
                rate=math.exp(rng.gauss(math.log(0.3), 0.8)), hour=rng.uniform(0, 24), since=since)


def run_tool(h: Host, s, rng: random.Random, tool: Tool, t: float) -> list:
    P = h.programs
    if tool.launch == "tty":
        p = child(h, s.shell(), tool.prog, t, tool.cmd)
    elif tool.launch == "cron":
        cron = Proc(h.pid(), 1, P["cron"], ("/usr/lib/systemd/systemd",), t - DAY, False, "/system.slice/cron.service",
                    "cron -f", 0)
        sh = Proc(h.pid(), cron.pid, P["sh"], (P["cron"].exe, "/usr/lib/systemd/systemd"), t, False,
                  "/system.slice/cron.service", f"/bin/sh -c {tool.cmd}", h.uid)
        p = child(h, sh, tool.prog, t, tool.cmd)
    else:
        p = Proc(h.pid(), 1, tool.prog, (P["systemd-user"].exe, "/usr/lib/systemd/systemd"), t, False,
                 cg_user(h, f"app.slice/{tool.unit}"), tool.cmd, h.uid)
    out = []
    tt = t + rng.uniform(0.05, 1.5)
    for f in tool.files:
        out.append(emit(h, p, f, tt))
        tt += rng.uniform(0.01, 2.0)
    return out


ACTIVITIES = {
    "git_remote": act_git_remote, "ssh": act_ssh, "gpg_sign": act_gpg_sign, "aws": act_aws,
    "terraform": act_terraform, "kubectl": act_kubectl, "docker": act_docker, "npm": act_npm, "twine": act_twine,
    "gcloud": act_gcloud, "dev_server": act_dev_server, "edit": act_edit, "browser": act_browser,
    "password_manager": act_password_manager, "wallet": act_wallet, "sync": act_sync, "ansible": act_ansible,
    "vscode_remote": act_vscode_remote, "scp_key": act_scp_key,
}

# Rate per working hour, by persona. Missing means 0.
RATES = {
    "backend": dict(git_remote=1.2, ssh=0.4, gpg_sign=0.5, aws=0.4, docker=0.4, npm=0.2, dev_server=0.3, edit=0.15,
                    browser=0.25, password_manager=0.1, vscode_remote=0.1, kubectl=0.2, gcloud=0.05, terraform=0.05),
    "frontend": dict(git_remote=1.0, gpg_sign=0.3, npm=0.8, dev_server=0.6, edit=0.2, browser=0.4, docker=0.1,
                     password_manager=0.1),
    "ops": dict(git_remote=0.6, ssh=1.5, kubectl=1.5, aws=0.8, terraform=0.3, ansible=0.2, docker=0.3, edit=0.2,
                browser=0.25, vault=0.0, gcloud=0.2, password_manager=0.2, scp_key=0.005),
    "data": dict(git_remote=0.5, ssh=0.5, gcloud=0.6, aws=0.4, twine=0.02, edit=0.1, browser=0.3, docker=0.2,
                 dev_server=0.1),
    "crypto": dict(wallet=0.5, browser=0.5, password_manager=0.3, git_remote=0.1, edit=0.02, sync=0.1),
    "office": dict(browser=0.6, password_manager=0.3, sync=0.2, ssh=0.02),
    "student": dict(git_remote=0.5, ssh=0.3, browser=0.5, edit=0.1, npm=0.1, dev_server=0.1),
    "security": dict(ssh=1.0, git_remote=0.5, gpg_sign=0.4, password_manager=0.4, browser=0.3, edit=0.2, aws=0.2,
                     kubectl=0.2, scp_key=0.01, vscode_remote=0.1),
}


# ------------------------------------------------------------- nightly jobs

def nightly(h: Host, rng: random.Random, t: float, cfg: dict) -> list:
    out = []
    if cfg.get("backup"):
        kind = cfg["backup"]
        files = h.all_files()
        if kind == "restic":  # root's systemd service
            p = Proc(h.pid(), 1, h.programs["restic"], ("/usr/lib/systemd/systemd",), t, False,
                     "/system.slice/restic-backup.service", "restic backup /home", 0)
        elif kind == "borg":  # root's cron job
            p = Proc(h.pid(), h.pid(), h.programs["borg"], ("/usr/bin/dash", "/usr/sbin/cron", "/usr/lib/systemd/systemd"),
                     t, False, "/system.slice/cron.service", "borg create", 0, comm="borg")
        else:  # the user's deja-dup, a user service
            p = Proc(h.pid(), 1, h.programs["deja-dup"], ("/usr/lib/systemd/systemd",) * 2, t, False,
                     cg_user(h, "app.slice/deja-dup-monitor.service"), "duplicity", h.uid)
        tt = t + rng.uniform(5, 120)
        for f in sorted(files):
            out.append(emit(h, p, f, tt))
            tt += rng.uniform(0.001, 0.4)
    if cfg.get("indexer") and rng.random() < 0.3:
        docs = [f for f in h.all_files() if "/Documents/" in f or "/src/" in f]
        if docs:
            prog = h.programs[cfg["indexer"]]
            p = Proc(h.pid(), 1, prog, ("/usr/lib/systemd/systemd",) * 2, t, False,
                     cg_user(h, f"app.slice/{prog.comm}.service"), prog.comm, h.uid)
            tt = t + rng.uniform(0, 3600)
            for f in docs:
                out.append(emit(h, p, f, tt))
                tt += rng.uniform(0.01, 2)
    return out


# ------------------------------------------------------------- the benign timeline

@dataclass
class HostPlan:
    """Per-host habits, drawn once."""
    start_h: float
    end_h: float
    weekend: float  # chance of working on a weekend day
    rate_scale: float
    rates: dict
    backup: str | None
    backup_h: float
    indexer: str | None
    agent_habit: float  # chance the key is in an agent for the day
    lunch: float
    days_off: set = field(default_factory=set)
    tools: list = field(default_factory=list)


def plan_host(h: Host, rng: random.Random, days: int) -> HostPlan:
    base = RATES[h.persona]
    rates = {k: v * math.exp(rng.gauss(0, 0.6)) for k, v in base.items() if rng.random() < 0.9}
    backup = None
    if rng.random() < 0.3:
        backup = rng.choice(("restic", "borg", "deja-dup"))
    indexer = "tracker" if rng.random() < 0.25 else ("baloo" if rng.random() < 0.1 else None)
    tools = []
    dev = h.persona not in ("office", "crypto")
    for _ in range(rng.choice((0, 1, 1, 2, 3, 4) if dev else (0, 0, 0, 1))):
        tl = make_tool(h, rng)
        if tl:
            tools.append(tl)
    if rng.random() < 0.5:  # a new tool appears during the month
        tl = make_tool(h, rng, since=rng.uniform(2, days - 2) * DAY)
        if tl:
            tools.append(tl)
    return HostPlan(tools=tools, start_h=rng.gauss(9, 1.2), end_h=rng.gauss(18, 1.5), weekend=rng.choice((0.0, 0.05, 0.2, 0.5)),
                    rate_scale=math.exp(rng.gauss(0, 0.5)), rates=rates, backup=backup, backup_h=rng.uniform(0, 5),
                    indexer=indexer, agent_habit=rng.choice((0.0, 0.0, 0.3, 0.8, 1.0)), lunch=rng.gauss(12.5, 0.5),
                    days_off={d for d in range(days) if rng.random() < 0.04})


def simulate_benign(h: Host, rng: random.Random, days: int, plan: HostPlan | None = None) -> list:
    """Requests from `days` days of normal use, in time order."""
    plan = plan or plan_host(h, rng, days)
    out = []
    for d in range(days):
        day0 = d * DAY
        # upgrades change binaries: a new exe identity
        if rng.random() < 0.08:
            for p in rng.sample(list(h.programs.values()), k=min(len(h.programs), rng.randrange(1, 6))):
                p.version += 1
        if plan.backup and (d % 7 != 6 or rng.random() < 0.5):
            out += nightly(h, rng, day0 + (plan.backup_h - h.tz) % 24 * HOUR, {"backup": plan.backup})
        if plan.indexer:
            out += nightly(h, rng, day0 + rng.uniform(0, 24) * HOUR, {"indexer": plan.indexer})
        bg = None
        for tl in plan.tools:
            if tl.launch == "tty" or day0 + DAY < tl.since:
                continue
            bg = bg or Session(h, rng, day0)
            n = 1 if tl.launch == "cron" else max(1, int(rng.expovariate(1 / max(0.5, tl.rate * 8))))
            for i in range(n):
                tt = day0 + ((tl.hour - h.tz) % 24) * HOUR + (i * rng.uniform(600, 7200) if tl.launch != "cron" else rng.uniform(0, 60))
                if tt >= tl.since:
                    out += run_tool(h, bg, rng, tl, tt)
        weekday = d % 7 < 5
        if d in plan.days_off or (not weekday and rng.random() > plan.weekend):
            continue
        start = plan.start_h + rng.gauss(0, 0.7)
        end = max(start + 2, plan.end_h + rng.gauss(0, 1.0)) if weekday else start + rng.uniform(1, 4)
        t = day0 + (start - h.tz) * HOUR
        t_end = day0 + (end - h.tz) * HOUR
        s = Session(h, rng, t)
        if rng.random() < plan.agent_habit:
            out += act_ssh_add(h, s, rng, t + rng.uniform(30, 1800))
        # Poisson arrivals of each activity, thinned at lunch
        events = []
        for name, rate in plan.rates.items():
            lam = rate * plan.rate_scale * (1 if weekday else 0.6)
            if lam <= 0:
                continue
            tt = t
            while True:
                tt += rng.expovariate(lam / HOUR)
                if tt >= t_end:
                    break
                local_h = ((tt / HOUR) + h.tz) % 24
                if abs(local_h - plan.lunch) < 0.4 and rng.random() < 0.8:
                    continue
                events.append((tt, name))
        if rng.random() < 0.7:
            events.append((t + rng.uniform(60, 1200), "browser"))
        for k, tl in enumerate(plan.tools):
            if tl.launch != "tty":
                continue
            tt = t
            while True:
                tt += rng.expovariate(tl.rate / HOUR)
                if tt >= t_end:
                    break
                if tt >= tl.since:
                    events.append((tt, f"tool{k}"))
        events.sort()
        for tt, name in events:
            if name.startswith("tool"):
                out += run_tool(h, s, rng, plan.tools[int(name[4:])], tt)
            else:
                out += ACTIVITIES[name](h, s, rng, tt)
    out.sort(key=lambda r: r.t)
    return out
