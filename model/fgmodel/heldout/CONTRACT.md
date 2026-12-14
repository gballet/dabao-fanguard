# Held-out generators: the contract

This folder is written by someone other than the person who trains and
tunes the model, and frozen (hashed in `model/frozen/heldout.sha256`) before
any training. The trainer runs this code only to evaluate, and does not read
it.

## What to write

`fgmodel/heldout/families.py` with:

- `FAMILIES: dict[str, callable]`. At least three attack families, each a
  function `(h: Host, rng: random.Random, benign: list[Request], episode: int) -> list[Request]`.
  Each returns the requests of one attack episode on host `h`, with
  `label=1`, `family=<its name>`, `episode=episode` on every record. `benign` is
  that host's benign stream, read only (for choosing a moment). Return `[]` if
  the host has nothing to attack.
- `make_host(rng: random.Random, idx: int) -> Host` and
  `simulate_benign(h: Host, rng: random.Random, days: int) -> list[Request]`:
  one benign variant, a kind of machine and user written from scratch, which
  the trainer's world does not have, with its own programs, paths and habits.

## Rules

- Import only `fgmodel.schema` (`Host`, `Program`, `Request`, constants) and the
  standard library. Do not read or import `fgmodel/world.py`, `fgmodel/attacks/`
  or anything the trainer writes; the point is that your shapes are your own.
- Families must receive hosts from both the trainer's world and your variant.
  Rely only on these `Host` fields: `host`, `user`, `uid`, `home`, `tz`, `files`
  (file class -> paths), `inodes`, `sizes`, `ctimes`, `profile_of`, `pid()`.
  Do not rely on `h.programs`: choose exe paths yourself.
- File classes in `h.files` that the trainer's world uses: ssh_key, aws, gcloud,
  kube, docker, npmrc, pypirc, gitcred, netrc, gh, gpg, vault, terraform,
  browser_firefox, browser_chromium, kdbx, wallet, envfile, keyring. Your benign
  variant may add others.
- Records only. Nothing here opens files, runs programs or touches the network.
- Families already used for training, so pick different ones: sweep_dropper,
  install_hook, slow_drip, trusted_tools, masquerade, riding_along,
  prompt_fatigue, injected.
- Fill every field of `Request` as the daemon would (see `schema.py`):
  `chain` is the exe of up to 4 ancestors nearest first; `age` is seconds since
  the process started; `exe_root` / `exe_pkg` describe the binary;
  `exe_id` and `cmd_hash` are short hex strings; `proc_reqs` counts the
  process's earlier requests. Times are seconds from a Monday 00:00 UTC; hosts
  are simulated for 28 days.
