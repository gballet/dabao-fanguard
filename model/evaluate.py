"""The test split: fresh hosts no run has seen. Run once per milestone.

    .venv/bin/python evaluate.py runs/main [runs/lofo-...]

Each run's threshold is the one its training chose on validation (1 false
warning per host-week); the test only applies it. For a leave-one-out run,
the left-out family is the one that counts.
"""

from __future__ import annotations

import json
import os
import sys

import numpy as np
import torch

import train
from fgmodel import metrics
from fgmodel.net import Net


def main():
    te = train.cached("test", 600, 0.6)
    dev = torch.device("mps" if torch.backends.mps.is_available() else "cpu")
    for run in sys.argv[1:]:
        v = json.load(open(os.path.join(run, "val.json")))
        args = v["args"]
        train.DROP[:] = []
        if args.get("drop_identity"):
            train.DROP[:] = [train.features.FIELDS.index(f) for f in train.IDENTITY]
        m = Net(C=args["C"]).to(dev)
        m.load_state_dict(torch.load(os.path.join(run, "model.pt"), map_location=dev))
        s = train.score(m, te, dev)
        thr = v["threshold"]
        res = dict(false_per_week=metrics.false_per_week(te, s, thr), detection=metrics.detection(te, s, thr),
                   auc=metrics.auc(s, te["label"]))
        json.dump(res, open(os.path.join(run, "test.json"), "w"), indent=1)
        lo = args.get("leave_out")
        dets = {lo: res["detection"][lo]} if lo else res["detection"]
        print(f"{run}: false warnings {res['false_per_week']:.2f}/host-week; " +
              ", ".join(f"{k} first {d['first']:.2f} first3 {d['first3']:.2f}" for k, d in dets.items()), flush=True)


if __name__ == "__main__":
    main()
