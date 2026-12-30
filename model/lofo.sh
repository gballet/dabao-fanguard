#!/bin/sh
# Main model, then one model per left-out family; validation numbers only.
set -e
cd "$(dirname "$0")"
PY=.venv/bin/python
STEPS=${STEPS:-4000}
$PY train.py --out runs/main --steps $STEPS
for f in injected install_hook masquerade prompt_fatigue riding_along slow_drip sweep_dropper trusted_tools; do
	$PY train.py --out runs/lofo-$f --leave-out $f --steps $STEPS
done
