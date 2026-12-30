"""How a model is judged.

- False warnings: warnings on benign requests per host-week, over every host
  of the set (attacked hosts have benign requests too).
- The threshold is chosen on validation benign requests so that this rate is
  `rate` (default 1 per host-week); test sets only apply it.
- Detection, per attack family: the share of episodes with a warning on
  their first request, within their first three, and on any.
"""

from __future__ import annotations

import numpy as np


def host_weeks(d: dict) -> float:
    return float(np.sum(d["host_days"])) / 7.0


def threshold_for_rate(d: dict, scores: np.ndarray, rate: float = 1.0) -> float:
    ben = scores[d["label"] == 0]
    k = int(np.floor(rate * host_weeks(d)))
    if k <= 0:
        return float(np.max(ben)) + 1e-6
    k = min(k, len(ben))
    return float(np.partition(ben, -k)[-k]) + 1e-9  # strictly above the k-th largest -> at most k warnings


def false_per_week(d: dict, scores: np.ndarray, thr: float) -> float:
    return float(np.sum((scores > thr) & (d["label"] == 0))) / host_weeks(d)


def detection(d: dict, scores: np.ndarray, thr: float) -> dict:
    out = {}
    lab = d["label"] == 1
    fam, host, epi, t = d["fam"], d["host"], d["epi"], d["t"]
    warn = scores > thr
    for f in sorted(set(fam[lab].tolist())):
        m = lab & (fam == f)
        rows = np.nonzero(m)[0]
        key = host[rows].astype(np.int64) * 1000 + epi[rows]
        order = np.lexsort((t[rows], key))
        rows, key = rows[order], key[order]
        starts = np.r_[0, np.nonzero(np.diff(key))[0] + 1]
        ends = np.r_[starts[1:], len(rows)]
        first = any3 = anyw = 0
        for s, e in zip(starts, ends):
            w = warn[rows[s:e]]
            first += bool(w[0])
            any3 += bool(w[:3].any())
            anyw += bool(w.any())
        n = len(starts)
        out[f] = dict(episodes=n, first=first / n, first3=any3 / n, any=anyw / n, requests=int(m.sum()),
                      req_rate=float(warn[m].mean()))
    return out


def auc(scores, labels) -> float:
    s = np.asarray(scores, np.float64)
    y = np.asarray(labels).astype(bool)
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s))
    ranks[order] = np.arange(1, len(s) + 1)
    npos, nneg = y.sum(), (~y).sum()
    if npos == 0 or nneg == 0:
        return float("nan")
    return float((ranks[y].sum() - npos * (npos + 1) / 2) / (npos * nneg))
