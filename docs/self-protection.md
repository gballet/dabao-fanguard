# Self-Protection Design (Issue #10)

> **WIP / Draft PR:** Tracking implementation of [gballet/dabao-fanguard#10](https://github.com/gballet/dabao-fanguard/issues/10).

## Goal
Prevent an attacker (or compromised user process) from modifying `dabao-fanguard`, its approver binary/script, or its enrolled dongle key material.

## Proposed Areas

1. **Privilege Separation / Dedicated User (OpenBSD-style)**
   - Isolate non-privileged work (e.g., serial/protocol parsing or helper processes) under a dedicated unprivileged user (`_fanguard` or `fanguard`) where possible, keeping only the minimal `CAP_SYS_ADMIN` / `CAP_DAC_READ_SEARCH` surface in the privileged process.
2. **Binary & Asset Ownership/Permission Checks at Startup**
   - Verify `/proc/self/exe` (the `dabao-fanguard` binary) is owned by `root` and not writable by group/others (`(st.st_mode & 0022) == 0`), matching the existing check on `cfg.dongle_key` in `src/daemon.c`.
   - Enforce the same root-owned, non-world/group-writable check on `cfg.approver` (and its parent directory) when running as root.
3. **Runtime Protection**
   - Evaluate protecting the daemon binary and `/etc/fanguard/` with `fanotify` permission/deny marks or read-only mount/immutable attributes where appropriate, without deadlocking `self_pid`.
4. **Tests**
   - Add self-protection test cases to `tests/gate-test.sh` (verifying non-root users cannot tamper with the daemon binary, approver, or `/etc/fanguard/dongle.pub`).
