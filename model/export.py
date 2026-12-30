"""Quantize a trained network to 8 bits, check it against the float one,
and write what the dongle needs:

- dongle/fanguard-dongle-core/model/model.bin: the weights and the threshold;
- dongle/fanguard-dongle-core/model/vectors.txt: requests of two synthetic
  hosts with the window hash and score the Rust code must reproduce.

    .venv/bin/python export.py runs/main
"""

from __future__ import annotations

import json
import os
import sys
import time

import numpy as np
import torch

from fgmodel import data, features, metrics, qint, reqtext
from fgmodel.net import Net

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "dongle", "fanguard-dongle-core", "model")


def int_scores(Q, d, rows, bs=2048):
    out = np.empty(len(rows), np.int64)
    for i in range(0, len(rows), bs):
        out[i:i + bs] = qint.infer(Q, features.windows(d, rows[i:i + bs]))
    return out


def main():
    run = sys.argv[1]
    va_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "data", "val-400-0.6-world.npz")
    model = Net()
    model.load_state_dict(torch.load(os.path.join(run, "model.pt"), map_location="cpu"))
    model.eval()
    va = data.load(va_path)
    rng = np.random.default_rng(0)
    cal = np.concatenate([np.nonzero(va["label"] == 1)[0], rng.choice(len(va["t"]), 20000, replace=False)])
    sc = qint.calibrate(model, features.windows(va, cal))
    Q = qint.quantize(model, sc)

    t0 = time.time()
    # All attack requests and a sample of benign ones: the sample's warnings are scaled up to the whole set.
    ben = np.nonzero(va["label"] == 0)[0]
    samp = rng.choice(ben, min(len(ben), 120_000), replace=False)
    rows = np.sort(np.concatenate([np.nonzero(va["label"] == 1)[0], samp]))
    w_ben = len(ben) / len(samp)
    sub = dict(va)
    si_rows = int_scores(Q, va, rows)
    with torch.no_grad():
        sf_rows = np.concatenate([model(torch.from_numpy(features.windows(va, rows[i:i + 4096]))).numpy()
                                  for i in range(0, len(rows), 4096)])
    def thr_for(s_rows):
        b = s_rows[va["label"][rows] == 0]
        k = max(1, int(np.floor(metrics.host_weeks(va) / w_ben)))
        return float(np.partition(b, -k)[-k])
    thr_f, thr_i = thr_for(sf_rows), int(thr_for(si_rows.astype(np.float64)))
    sf = np.full(len(va["t"]), -1e9); sf[rows] = sf_rows
    si = np.full(len(va["t"]), -2**40, np.int64); si[rows] = si_rows
    rep = dict(
        seconds=round(time.time() - t0),
        auc_float=metrics.auc(sf_rows, va["label"][rows]), auc_int=metrics.auc(si_rows, va["label"][rows]),
        corr=float(np.corrcoef(sf_rows, si_rows * Q["fc2"]["s"])[0, 1]),
        warn_agree=float(np.mean((sf_rows > thr_f) == (si_rows > thr_i))),
        threshold_int=thr_i,
        false_per_week_int=float(np.sum(si_rows[va["label"][rows] == 0] > thr_i)) * w_ben / metrics.host_weeks(va),
        detection_int=metrics.detection(va, si.astype(np.float64), thr_i),
        detection_float=metrics.detection(va, sf, thr_f),
        macs=model.macs(), weights=model.n_weights(),
    )
    os.makedirs(OUT, exist_ok=True)
    blob = qint.export(Q, thr_i)
    open(os.path.join(OUT, "model.bin"), "wb").write(blob)
    rep["blob_bytes"] = len(blob)
    json.dump(rep, open(os.path.join(run, "export.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in rep.items() if not k.startswith("detection")}, indent=1))
    for f in rep["detection_int"]:
        a, b = rep["detection_float"][f], rep["detection_int"][f]
        print(f"  {f:16s} first float {a['first']:.2f} int {b['first']:.2f}   first3 float {a['first3']:.2f} int {b['first3']:.2f}")

    # vectors: two hosts, a week each, with an attack
    lines = []
    n = 0
    for seed, fam in ((30_000_001, "sweep_dropper"), (30_000_002, "slow_drip")):
        h, ans = data.host_stream(seed, fam, days=7)
        d = features.extract(ans)
        X = features.windows(d, np.arange(len(ans)))
        s = qint.infer(Q, X)
        for i, a in enumerate(ans):
            reset = a.reset_before or i == 0  # each host starts with a fresh dongle
            flat = ",".join(str(v) for v in X[i].reshape(-1).tolist())
            lines.append("#req")
            lines.append(reqtext.format(a.req).rstrip("\n"))
            extra = f" win={flat}" if n < 3 else ""
            lines.append(f"#end reset={int(reset)} outcome={features.OUTCOME_ID[a.outcome]} "
                         f"lat_ms={features.latency_ms(a)} winh={features.fnv1a(flat)} score={int(s[i])}{extra}")
            n += 1
    open(os.path.join(OUT, "vectors.txt"), "w").write("\n".join(lines) + "\n")
    print(f"vectors: {n} requests, blob {len(blob)} bytes")


if __name__ == "__main__":
    main()
