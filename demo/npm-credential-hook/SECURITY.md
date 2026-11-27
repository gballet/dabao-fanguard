# Security policy

This directory is a **defensive demonstration**, not a package or a product.
It is intentionally not publishable (`"private": true`) and contains no
network code. The bundled fake home is the default; scanning the real `$HOME`
requires explicit opt-in (`--home "$HOME"` or `DABAO_DEMO_ALLOW_REAL_HOME=1`).
For a non-fixture root, SHA-256 output is withheld unless
`DABAO_DEMO_RAW_HASH=1`.

## Reporting

If you find a way this demo could touch data it does not need, leave the
machine, or fail in a way that could damage a host, please open a private
security advisory on GitHub rather than a public issue.

Please do **not**:

- run this on a machine you do not own or administer;
- turn it into a real stealer, add exfiltration, or publish it under a name
  that suggests it is a useful dependency;
- paste its output into public issues: file names and hashes are sensitive
  metadata, and a SHA-256 of a low-entropy token is an offline-guessing oracle.
