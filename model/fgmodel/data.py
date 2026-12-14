"""Datasets: synthetic hosts, attacks injected, features extracted.

Every host gets its own seed; train, validation and test hosts never share
one. A host with attacks gets episodes of exactly one family, so that a
family can be left out of training by leaving out its hosts, with no trace
of it even in other requests' history.
"""

from __future__ import annotations

import os
import random
from concurrent.futures import ProcessPoolExecutor

import numpy as np

from . import features, timeline, world
from .attacks import FAMILIES

SPLIT_BASE = {"train": 0, "val": 10_000_000, "test": 20_000_000}


def host_stream(seed: int, family: str | None, days: int = 28, gen=None):
    """One host's answered stream. `gen` replaces the world (benign variant):
    an object with make_host and simulate_benign. `family` names an attack
    family, from FAMILIES or from `fams`."""
    rng = random.Random(seed)
    W = gen or world
    h = W.make_host(rng, seed)
    benign = W.simulate_benign(h, rng, days)
    attacks = []
    if family is not None:
        fams = getattr(gen, "FAMILIES", None) if gen is not None and family not in FAMILIES else FAMILIES
        fn = (fams or FAMILIES)[family]
        for ep in range(rng.choice((1, 1, 2, 3, 4))):
            attacks += fn(h, rng, benign, ep)
    return h, timeline.assemble(h, benign + attacks, rng)


def _one(args):
    seed, family, days, gen_name = args
    gen = None
    if gen_name == "heldout":
        from . import heldout as gen  # noqa: F811
    h, ans = host_stream(seed, family, days, gen)
    d = features.extract(ans)
    d["host_seed"] = seed
    d["days"] = days
    d["persona"] = getattr(h, "persona", "")
    d["family_of_host"] = family or "benign"
    return d


def make_split(split: str, n_hosts: int, families: list, attack_share: float, days: int = 28,
               gen_name: str | None = None, workers: int | None = None, offset: int = 0) -> list:
    """n_hosts hosts; a share of them attacked, families in turn."""
    base = SPLIT_BASE[split] + offset
    jobs = []
    k = 0
    for i in range(n_hosts):
        r = random.Random(base + i + 7_777_777)
        fam = None
        if families and r.random() < attack_share:
            fam = families[k % len(families)]
            k += 1
        jobs.append((base + i, fam, days, gen_name))
    with ProcessPoolExecutor(workers or os.cpu_count()) as ex:
        return list(ex.map(_one, jobs, chunksize=4))


def concat(streams: list) -> dict:
    """Streams -> one dict of arrays; seg and row indices shifted; per-row host index."""
    out = {}
    off = 0
    keys = ("stat", "keys", "t", "oc", "lat", "seg", "label", "fam", "epi")
    parts = {k: [] for k in keys}
    host = []
    for hi, d in enumerate(streams):
        n = len(d["t"])
        for k in keys:
            v = d[k]
            if k == "seg":
                v = v + off
            parts[k].append(v)
        host.append(np.full(n, hi, np.int32))
        off += n
    for k in keys:
        out[k] = np.concatenate(parts[k]) if parts[k] else np.zeros(0)
    out["host"] = np.concatenate(host) if host else np.zeros(0, np.int32)
    out["host_days"] = np.array([d["days"] for d in streams])
    out["host_family"] = np.array([d["family_of_host"] for d in streams])
    return out


def save(path: str, d: dict):
    np.savez_compressed(path, **d)


def load(path: str) -> dict:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}
