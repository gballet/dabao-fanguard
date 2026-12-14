"""Names that both benign tools and attackers use.

An attacker chooses its binary's name, folder, command line and service
name; so does a user writing their own tools. Both draw from this pool, so
that a name by itself says nothing and the model has to judge by behaviour.
"""

from __future__ import annotations

import random

POOL = (
    "update", "updater", "helper", "sync", "backup", "agent", "daemon", "monitor", "sysmon", "watcher", "notify",
    "notifier", "indexer", "tracker", "cache", "cleanup", "cleaner", "launcher", "runner", "worker", "service",
    "server", "client", "bridge", "proxy", "tunnel", "vpn", "wg-up", "deploy", "release", "publish", "build",
    "make-release", "rotate-keys", "aws-sso", "aws-login", "kube-ctx", "kctx", "kns", "k8s-login", "gcp-auth",
    "creds", "secrets", "vault-login", "token", "refresh-token", "mfa", "otp", "pass", "pw", "keys", "keysync",
    "dotfiles", "dots", "stow", "bootstrap", "setup", "install", "init", "post-install", "postinstall",
    "node", "python3", "python", "ruby", "perl", "bash", "sh", "deno", "bun", "go", "java", "dotnet",
    "chrome_crashpad", "crashpad_handler", "gvfsd-helper", "dbus-launch", "xdg-open", "kworker", "systemd-helper",
    "pipewire-helper", "gnome-update", "tracker-extract", "evolution-sync", "update-notifier", "snapd-helper",
    "firefox", "chrome", "code", "ssh", "git", "gpg", "docker", "kubectl", "terraform", "npm", "pip",
    "x" , "a", "t", "run", "main", "app", "bin", "tool", "util", "cli", "s", "go-build", "rustc-helper",
    "jupyter", "ipython", "notebook", "conda", "mamba", "poetry", "pdm", "uv", "pipx", "cargo-watch",
    "obsidian", "zotero", "joplin", "logseq", "signal", "slack", "discord", "zoom", "teams", "spotify",
    "steam", "lutris", "wine", "proton", "bottles", "flameshot", "copyq", "keepassxc-proxy", "bitwarden",
    "rclone", "restic-wrapper", "borgmatic", "syncthing", "nextcloud", "owncloud", "dropbox", "megasync",
)

DIRS_HOME = ("bin", ".local/bin", ".local/share/{n}", ".config/{n}", ".cache/{n}", "src/{n}", "projects/{n}/bin",
             "go/bin", ".cargo/bin", ".npm-global/bin", ".local/opt/{n}", "Downloads", ".var/app/{n}",
             "Applications", ".bun/bin", ".deno/bin")
DIRS_TMP = ("/tmp", "/tmp/.{n}", "/var/tmp", "/dev/shm", "/run/user/{uid}")


def word(rng: random.Random) -> str:
    w = rng.choice(POOL)
    r = rng.random()
    if r < 0.15:
        w = w + "-" + rng.choice(POOL)
    elif r < 0.25:
        w = w + str(rng.randrange(2, 30))
    elif r < 0.3:
        w = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randrange(3, 10)))
    return w


def exe_path(rng: random.Random, home: str, uid: int, name: str | None = None, tmp_share: float = 0.15) -> str:
    name = name or word(rng)
    if rng.random() < tmp_share:
        d = rng.choice(DIRS_TMP).format(n=word(rng), uid=uid)
    else:
        d = home + "/" + rng.choice(DIRS_HOME).format(n=word(rng))
    return f"{d}/{name}"


def cmdline(rng: random.Random, name: str) -> str:
    args = " ".join(rng.choice(("--quiet", "-v", "run", "sync", "--once", "--daemon", "login", "push", "status",
                                "-c", "config.yml", "--profile", "default", "start", "-f", "x"))
                    for _ in range(rng.randrange(0, 4)))
    return f"{name} {args} {rng.randrange(10**6)}" if rng.random() < 0.3 else f"{name} {args}"


def unit(rng: random.Random) -> str:
    return f"{word(rng)}.service"
