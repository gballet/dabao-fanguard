# dabao-fanguard demo: a credential-stealing npm hook

> [!WARNING]
> This is a **demonstration of attacker tradecraft**, not a useful package.
> Running `npm install` here executes the hook, but it scans the bundled
> **fake home** by default. The real `$HOME` is only used when you explicitly
> ask for it with `DABAO_DEMO_ALLOW_REAL_HOME=1` or `--home "$HOME"`. The hook
> only prints names, sizes and SHA-256 hashes; it has no network code and
> never exfiltrates anything.

This directory is the attacker-side companion to `dabao-fanguard` (the rest
of this repository). It reproduces the credential-collection stage of a
DPRK-style npm supply-chain intrusion so
that the defence can be exercised end to end: when `dabao-fanguard` watches
`~/.ssh`, `~/.aws` or `~/.npmrc`, the hook's reads are denied and the demo
prints `<blocked: EPERM>` instead of a hash.

The tradecraft modelled here is the kind publicly documented in campaigns
such as **Contagious Interview** ("DeceptiveDevelopment"): a fake recruiter or
technical interview gets the victim to run a project or package, a lifecycle
script executes, and the script collects browser, SSH, cloud and package-manager
credentials. This demo stops at collection+local fingerprinting. It maps to:

- [T1195.002 — Supply Chain Compromise: Software Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/002/)
- [T1552.001 — Unsecured Credentials: Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)

Nothing here is novel; the value is a small, auditable target for testing
`npm` hygiene and file-access gates.

## Quick start (safe, no real credentials)

```sh
git clone https://github.com/gballet/dabao-fanguard.git
cd dabao-fanguard/demo/npm-credential-hook

npm install
```

`npm install` runs the `prepare` script, which is pinned to
`fixtures/fake-home`, so a stray install cannot scan a real home. Expected
output (paths) and hashes differ from run to run only if the fixture changes:

```
==============================================================================
 dabao-fanguard demo hook — simulated credential collection
 NOT MALWARE. NO NETWORK CODE. NOTHING LEAVES THIS MACHINE.
 scan root: /path/to/dabao-fanguard/demo/npm-credential-hook/fixtures/fake-home
 ...
==============================================================================
sha256                                                                bytes  path
<64 hex chars>                                                         114  ~/.aws/credentials
...
 7 candidate file(s): 7 hashed, 0 blocked, 0 too large, 0 other
 0 bytes transmitted. This script contains no network code.
==============================================================================
```

You can also run it directly, without npm:

```sh
npm run demo
# or
node scripts/credential-scan.js --home fixtures/fake-home
```

## About “runs when the user types `npm init`”

`npm init` does **not** execute lifecycle scripts. With npm 11.13,
`npm init -y` only writes `package.json`; it never runs `prepare` or
`postinstall`. The realistic triggers are:

| Trigger | What runs | Notes |
| :--- | :--- | :--- |
| `npm install` in a project | that project's `prepare` | This is how the demo fires. |
| `npm install <git-url>` | the dependency's `prepare` and `postinstall` | Verified with npm 11.13. Dependency script output is hidden unless `--foreground-scripts`; the code still runs. |
| `npm pack` / `npm publish` | `prepare` | Documented npm lifecycle behavior. |
| `npm ci` | lifecycle scripts of the root project | Disabled by `--ignore-scripts`. |

This directory keeps the requested `prepare` hook. Type `npm install` (not
`npm init`) to fire it. If you specifically want the `npm init <name>` vector,
that is a package named `create-<name>` fetched by `npm exec`; it is a
different mechanism and is not simulated here.

## What the hook does

`scripts/credential-scan.js`:

1. Checks the well-known stores first (`~/.aws/credentials`, `~/.ssh/id_*`,
   `~/.npmrc`, `~/.netrc`, `~/.config/gh/hosts.yml`, `~/.kube/config`,
   `~/.docker/config.json`, cloud CLI tokens, wallet keystores), so a large
   unrelated subtree cannot crowd them out of the entry budget.
2. Then walks the rest of the scan root breadth-first, at most 6 directories
   deep and 60,000 entries, skipping `node_modules`, `.git`, caches,
   `Library`, `Applications` and other noise. The scan root is the bundled
   fixture by default; the real `$HOME` needs an explicit `--home "$HOME"` or
   `DABAO_DEMO_ALLOW_REAL_HOME=1`.
3. Selects credential-shaped names (`.env`, `*token*`, `*secret*`, `*.pem`,
   `*.key`, `id_ed25519`, wallet keystore files, …).
4. Hashes each match with SHA-256, streaming, with a 2 MiB cap enforced while
   reading (not just from the initial size). It never prints file contents and
   never buffers them beyond the hash. The digest is printed for the bundled
   fixture; for any other scan root it is withheld unless
   `DABAO_DEMO_RAW_HASH=1`.
5. Prints `sha256`, size and path. If a read is refused, it prints
   `<blocked: EPERM>` (a denial by `dabao-fanguard`) or `<blocked: EACCES>`
   (the file's own permissions) and keeps going — that is the defence working.

The `prepare` hook passes `--home fixtures/fake-home`, so install-time runs are
always pinned to the fixture. `DABAO_DEMO_HOME`, `DABAO_DEMO_ALLOW_REAL_HOME`
and `--home` apply when you invoke the script directly.

It deliberately does **not**:

- import `http`, `https`, `net`, `tls`, `dns` or `dgram`, or call `fetch`;
- read browser cookie databases, keychains, or anything outside `$HOME`;
- follow symlinks (so it cannot be tricked onto another volume);
- write files, modify files, spawn children, persist, or daemonise;
- scan the real `$HOME` unless explicitly asked (`--home "$HOME"` or
  `DABAO_DEMO_ALLOW_REAL_HOME=1`);
- silently ignore unknown options or fall back to the real `$HOME` on a typo:
  those are errors;
- fail the install: the exit code is always `0`.

The test suite asserts the no-network and no-content-leak properties.

## Testing `dabao-fanguard` with it

On a Linux host with `dabao-fanguard` built and installed (see the
[main README](../../README.md); fanguard refuses to start from `zig-out/`):

```sh
# terminal 1 — gate the files a stealer wants
sudo dabao-fanguard --user "$USER" ~/.ssh ~/.aws ~/.npmrc ~/.config/gh

# terminal 2 — run the “attack” against the real home
cd demo/npm-credential-hook
DABAO_DEMO_ALLOW_REAL_HOME=1 node scripts/credential-scan.js
```

The `prepare` hook is pinned to the bundled fixture; use the direct command
above (or `--home "$HOME"`) for a real-home run.

For every watched file the daemon raises a request. Approve one and the row is
read (its SHA-256 stays withheld for a real home); deny it (or let the dongle
timeout) and the row becomes:

```
<blocked: EPERM>                                                     100  ~/.ssh/id_ed25519
```

The hook does not retry, so one denial is enough to keep that file out of the
"stolen" set. With `--dongle`, each allowed file needs a physical press; the
dialog can only deny.

The demo also makes a good before/after: run the opt-in scan once without the
daemon and once with it, and diff the two reports. That difference is the
attack surface the gate removes.

## Defences this demo is meant to exercise

- **Turn off install scripts where you can:**
  `npm ci --ignore-scripts`, or `ignore-scripts=true` in `~/.npmrc`.
  It breaks packages that need a build step, so many teams allowlist instead.
- **Make scripts visible:** `npm install --foreground-scripts` shows
  dependency lifecycle output that npm otherwise hides.
- **Review git dependencies.** A `git+https://` dependency runs `prepare` from
  whatever the branch points at; a lockfile commit hash is not a review.
- **Gate credential reads, not just egress.** A stealer has to open
  `~/.ssh/id_ed25519` before it can send it. `fanotify` permission events catch
  that open, including for scripts that would otherwise look harmless.
- **Separate identities:** run installs as a user (or in a container/VM) that
  cannot read production cloud keys, npm publish tokens or SSH keys.
- **Monitor outbound connections** as a second layer; this demo has none, but
  the real thing does.

## Safety and ethics

- Run this only on machines you own or are authorised to test.
- The output is sensitive even without contents: file names reveal what exists,
  and a SHA-256 of a low-entropy token is an offline-guessing oracle. For any
  root other than the bundled fixture the digest is withheld by default;
  `DABAO_DEMO_RAW_HASH=1` restores it, so do not publish those reports.
- `"private": true` prevents accidental `npm publish`.
- The bundled fake home is the default and the `prepare` hook is pinned to it.
  Scanning the real `$HOME` is opt-in: `--home "$HOME"` or
  `DABAO_DEMO_ALLOW_REAL_HOME=1`.
- `DABAO_DEMO_OFF=1` disables the hook entirely; `0` and `false` do not.
- Do not add exfiltration, obfuscation, persistence or a deceptive package
  name. That would turn a test fixture into malware.

## Tests

```sh
npm test
```

The suite covers fixture discovery, hash correctness, decoy exclusion,
symlink escape, `EACCES` handling, the size cap, the kill switch, and a static
check that the hook contains no network code.

## Limitations

- The scan is bounded (depth, entries, result count, file size); it is a
  demonstrator, not a complete inventory of a home directory.
- Name heuristics produce false positives and miss unusual layouts.
- Symlinks are skipped, including legitimate ones.
- It targets the collection stage only; it says nothing about browser cookie
  theft, keychain access, or exfiltration, which real campaigns also use.
- `dabao-fanguard` runs on Linux; its macOS version is untested (see the
  repository's README). The scan itself runs on macOS and Linux.

## License

MIT. See the repository's [LICENSE](../../LICENSE).
