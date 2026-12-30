"""Generate data (cached), train the float network, report validation numbers.

    .venv/bin/python train.py --out runs/main
    .venv/bin/python train.py --out runs/lofo-slow_drip --leave-out slow_drip

The test split is not read here.
"""

from __future__ import annotations

import argparse
import json
import os
import time

import numpy as np
import torch
import torch.nn.functional as F

from fgmodel import data, features, metrics
from fgmodel.attacks import FAMILIES
from fgmodel.net import Net

HERE = os.path.dirname(os.path.abspath(__file__))


def cached(split, n_hosts, share, gen_name=None):
    os.makedirs(os.path.join(HERE, "data"), exist_ok=True)
    tag = f"{split}-{n_hosts}-{share}-{gen_name or 'world'}"
    path = os.path.join(HERE, "data", tag + ".npz")
    if os.path.exists(path):
        return data.load(path)
    t0 = time.time()
    fams = sorted(FAMILIES) if gen_name is None else None
    d = data.concat(data.make_split(split, n_hosts, fams, share, gen_name=gen_name))
    data.save(path, d)
    print(f"made {tag}: {len(d['t'])} requests, {int(d['label'].sum())} attack, {time.time() - t0:.0f}s", flush=True)
    return d


def drop_family_hosts(d, fam):
    keep_h = np.nonzero(d["host_family"] != fam)[0]
    keep = np.isin(d["host"], keep_h)
    rows = np.nonzero(keep)[0]
    remap = -np.ones(len(d["t"]), np.int64)
    remap[rows] = np.arange(len(rows))
    hmap = -np.ones(len(d["host_days"]), np.int64)
    hmap[keep_h] = np.arange(len(keep_h))
    out = {k: d[k][rows] for k in ("stat", "keys", "t", "oc", "lat", "label", "fam", "epi")}
    out["seg"] = remap[d["seg"][rows]]
    out["host"] = hmap[d["host"][rows]].astype(np.int32)
    out["host_days"] = d["host_days"][keep_h]
    out["host_family"] = d["host_family"][keep_h]
    return out


IDENTITY = ("exe", "comm", "par1", "par2", "par34", "base", "unit", "pair")
DROP = []  # field indices set to bucket 0 everywhere (ablation)


def win(d, rows):
    x = features.windows(d, rows)
    if DROP:
        sel = x[:, :, DROP]
        x[:, :, DROP] = np.where(sel >= 0, 0, sel)
    return x


@torch.no_grad()
def score(model, d, dev, bs=4096):
    model.eval()
    out = np.empty(len(d["t"]), np.float32)
    for i in range(0, len(out), bs):
        rows = np.arange(i, min(i + bs, len(out)))
        x = torch.from_numpy(win(d, rows)).to(dev)
        out[rows] = model(x).float().cpu().numpy()
    return out


def evaluate(model, d, dev, thr=None, rate=1.0):
    s = score(model, d, dev)
    if thr is None:
        thr = metrics.threshold_for_rate(d, s, rate)
    return s, thr, dict(auc=metrics.auc(s, d["label"]), false_per_week=metrics.false_per_week(d, s, thr),
                        detection=metrics.detection(d, s, thr))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--leave-out", default=None)
    ap.add_argument("--train-hosts", type=int, default=3000)
    ap.add_argument("--val-hosts", type=int, default=400)
    ap.add_argument("--steps", type=int, default=6000)
    ap.add_argument("--bs", type=int, default=512)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--C", type=int, default=128)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--drop-identity", action="store_true", help="hide program, parent, file and unit names")
    ap.add_argument("--field-dropout", type=float, default=0.0)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.drop_identity:
        DROP[:] = [features.FIELDS.index(f) for f in IDENTITY if f != "exe"] + [features.FIELDS.index("exe")]
    torch.manual_seed(a.seed)
    rng = np.random.default_rng(a.seed)
    dev = torch.device("mps" if torch.backends.mps.is_available() else "cpu")

    tr = cached("train", a.train_hosts, 0.6)
    va = cached("val", a.val_hosts, 0.6)
    if a.leave_out:
        tr = drop_family_hosts(tr, a.leave_out)
        va_fit = drop_family_hosts(va, a.leave_out)
    else:
        va_fit = va
    pos = np.nonzero(tr["label"] == 1)[0]
    neg = np.nonzero(tr["label"] == 0)[0]
    print(f"train rows {len(tr['t'])} (attack {len(pos)}), val rows {len(va['t'])}", flush=True)

    model = Net(C=a.C).to(dev)
    print(f"weights {model.n_weights()}, MACs per request {model.macs()}", flush=True)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=a.lr, total_steps=a.steps, pct_start=0.1)
    npos = a.bs // 4
    t0 = time.time()
    for step in range(1, a.steps + 1):
        model.train()
        rows = np.concatenate([rng.choice(pos, npos), rng.choice(neg, a.bs - npos)])
        xn = win(tr, rows)
        if a.field_dropout > 0:  # hide whole fields at random, so that no single field carries the decision
            m = rng.random((len(rows), 1, features.N_FIELDS)) < a.field_dropout
            m[:, :, 0] = False  # field 0 also marks empty slots
            xn = np.where(m & (xn >= 0), 0, xn)
        x = torch.from_numpy(xn).to(dev)
        y = torch.from_numpy(tr["label"][rows].astype(np.float32)).to(dev)
        loss = F.binary_cross_entropy_with_logits(model(x), y)
        opt.zero_grad()
        loss.backward()
        opt.step()
        sched.step()
        if step % 500 == 0 or step == a.steps:
            print(f"step {step} loss {loss.item():.4f} {time.time() - t0:.0f}s", flush=True)
    torch.save(model.state_dict(), os.path.join(a.out, "model.pt"))

    s, thr, res = evaluate(model, va_fit, dev)
    res_all = {"threshold": thr, "val_fit": res}
    if a.leave_out:
        s2, _, r2 = evaluate(model, va, dev, thr=thr)
        res_all["val_all"] = r2
    res_all["args"] = vars(a)
    json.dump(res_all, open(os.path.join(a.out, "val.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "detection"}))
    for f, r in (res_all.get("val_all", res)["detection"]).items():
        print(f"  {f:16s} eps {r['episodes']:4d}  first {r['first']:.2f}  first3 {r['first3']:.2f}  any {r['any']:.2f}")


if __name__ == "__main__":
    main()
