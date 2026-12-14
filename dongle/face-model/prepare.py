"""Cuts the faces out of the training and test pictures.

    prepare.py SRC DATA OUT

SRC is the root of this repository: its src/facecrop.c, the code that the
daemon's camera helper finds and cuts out a face with, does the same here.
DATA holds celeba/*.parquet (CelebA with identities) and lfw/ (LFW,
"funneled", with pairs.txt); see README.md. Written to OUT:

    celeba.npy      the face of each CelebA picture, 96 pixels a side: half as
                    much again as what the dongle takes, so that training can
                    shift, turn and scale it
    celeba_ids.npy  who each of them shows
    lfw.npy         the face of each LFW picture, exactly as the camera
                    helper would send it to the dongle
    lfw_pairs.npy   the 6000 test pairs: two rows of lfw.npy (-1: no face was
                    found in that picture) and whether they show one person
"""

import ctypes
import io
import multiprocessing
import pathlib
import subprocess
import sys

import numpy as np
import pyarrow.parquet as pq
from PIL import Image

SIDE = 64      # FG_FACE_SIDE
MARGIN = 1.1   # FG_FACE_MARGIN
WIDE = 96      # side of a training picture
CENTRAL = 1    # FG_FACE_CENTRAL


class Face(ctypes.Structure):
    _fields_ = [("row", ctypes.c_float), ("col", ctypes.c_float), ("size", ctypes.c_float), ("score", ctypes.c_float)]


def build(src):
    lib = "/tmp/libfacecrop.so"
    subprocess.run(
        ["gcc", "-O2", "-shared", "-fPIC", "-o", lib, f"{src}/src/facecrop.c", f"{src}/src/pico/picornt.c", "-lm"],
        check=True,
    )
    return lib


class Cropper:
    def __init__(self, src, lib):
        self.lib = ctypes.CDLL(lib)
        cascade = pathlib.Path(src, "src/pico/facefinder").read_bytes()
        # The detector wants its cascade at an aligned address.
        self.cascade = np.frombuffer(cascade, dtype=np.uint8).copy()
        assert self.cascade.ctypes.data % 8 == 0
        self.lib.fg_face_find.restype = ctypes.c_bool
        self.lib.fg_face_sample.argtypes = [ctypes.c_void_p] + [ctypes.c_int] * 3 + [ctypes.c_float] * 3 + [
            ctypes.c_int,
            ctypes.c_void_p,
        ]
        self.lib.fg_face_normalize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

    def find(self, grey):
        face = Face()
        rows, cols = grey.shape
        found = self.lib.fg_face_find(
            ctypes.c_void_p(self.cascade.ctypes.data), ctypes.c_void_p(grey.ctypes.data), rows, cols, cols, CENTRAL,
            ctypes.byref(face),
        )
        return face if found else None

    def sample(self, grey, face, scale, n):
        out = np.empty((n, n), dtype=np.uint8)
        rows, cols = grey.shape
        self.lib.fg_face_sample(grey.ctypes.data, rows, cols, cols, face.row, face.col, scale * face.size, n, out.ctypes.data)
        return out

    def as_sent(self, grey, face):
        """What fg_face_picture() makes of the picture."""
        out = self.sample(grey, face, MARGIN, SIDE)
        self.lib.fg_face_normalize(out.ctypes.data, out.size)
        return out


def grey_of(data):
    return np.ascontiguousarray(np.asarray(Image.open(io.BytesIO(data)).convert("L")))


cropper = None


def start(src, lib):
    global cropper
    cropper = Cropper(src, lib)


def celeba_file(path):
    faces, ids, seen = [], [], 0
    f = pq.ParquetFile(path)
    for group in range(f.metadata.num_row_groups):
        table = f.read_row_group(group, columns=["image", "celeb_id"])
        for image, who in zip(table.column("image").to_pylist(), table.column("celeb_id").to_pylist()):
            seen += 1
            grey = grey_of(image["bytes"])
            face = cropper.find(grey)
            if face is not None:
                faces.append(cropper.sample(grey, face, MARGIN * WIDE / SIDE, WIDE))
                ids.append(who)
    return np.stack(faces), np.array(ids, dtype=np.int64), seen


def lfw_file(path):
    grey = grey_of(pathlib.Path(path).read_bytes())
    face = cropper.find(grey)
    return None if face is None else cropper.as_sent(grey, face)


def main():
    src, data, out = sys.argv[1:]
    out = pathlib.Path(out)
    lib = build(src)
    with multiprocessing.Pool(initializer=start, initargs=(src, lib)) as pool:
        lfw = pathlib.Path(data, "lfw")
        names = sorted(str(p.relative_to(lfw / "lfw_funneled")) for p in lfw.glob("lfw_funneled/*/*.jpg"))
        found = pool.map(lfw_file, [str(lfw / "lfw_funneled" / n) for n in names], chunksize=64)
        row, faces = {}, []
        for name, face in zip(names, found):
            row[name] = -1 if face is None else len(faces)
            if face is not None:
                faces.append(face)
        np.save(out / "lfw.npy", np.stack(faces))
        print(f"LFW: a face found in {len(faces)} of {len(names)} pictures", flush=True)

        pairs = []
        lines = pathlib.Path(lfw, "pairs.txt").read_text().splitlines()[1:]
        for line in lines:
            w = line.split()
            a, i, b, j = (w[0], w[1], w[0], w[2]) if len(w) == 3 else w
            pairs.append((row[f"{a}/{a}_{int(i):04d}.jpg"], row[f"{b}/{b}_{int(j):04d}.jpg"], len(w) == 3))
        np.save(out / "lfw_pairs.npy", np.array(pairs, dtype=np.int64))

        files = sorted(str(p) for p in pathlib.Path(data, "celeba").glob("*.parquet"))
        faces, ids, seen = zip(*pool.map(celeba_file, files, chunksize=1))
        faces, ids = np.concatenate(faces), np.concatenate(ids)
        np.save(out / "celeba.npy", faces)
        np.save(out / "celeba_ids.npy", ids)
        print(f"CelebA: a face found in {len(faces)} of {sum(seen)} pictures, of {len(set(ids.tolist()))} people")


if __name__ == "__main__":
    main()
