#!/bin/sh
# Leave-one-family-out for a variant: ./lofo-variant.sh NAME [train.py options]
set -e
cd "$(dirname "$0")"
name=$1; shift
for f in injected install_hook masquerade sweep_dropper trusted_tools prompt_fatigue riding_along slow_drip; do
	.venv/bin/python train.py --out runs/$name-lofo-$f --leave-out $f --steps ${STEPS:-4000} "$@"
done
