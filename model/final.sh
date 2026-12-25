#!/bin/sh
# The milestone-1 runs, on freshly generated data: the final model, then one
# leave-one-family-out run per family, all with field dropout 0.2.
set -e
cd "$(dirname "$0")"
.venv/bin/python train.py --out runs/final --steps 6000 --field-dropout 0.2
STEPS=4000 ./lofo-variant.sh final --field-dropout 0.2
.venv/bin/python export.py runs/final
./rust-test.sh model::
.venv/bin/python evaluate.py runs/final runs/final-lofo-*
