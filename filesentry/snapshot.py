"""Take a snapshot of a folder tree: for every file its hash, size, mode, owner and a little about its content."""
import gzip
import hashlib
import json
import math
import os
import stat
from collections import Counter

from .watchlist import persistence

SKIP_DIRS = {"proc", "sys", "run", "dev/pts", ".git", "__pycache__", "node_modules"}
HEAD = 4096


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def describe(path, st, max_hash=50 * 1024 * 1024):
    rec = {"size": st.st_size, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid, "mtime": int(st.st_mtime)}
    if st.st_size > max_hash:
        rec["sha256"] = "skipped-large"
        return rec
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            head = fh.read(HEAD)
            h.update(head)
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        rec["sha256"] = f"unreadable:{e.errno}"
        return rec
    rec["sha256"] = h.hexdigest()
    rec["entropy"] = round(entropy(head), 2)       # bits per byte of the first 4 KB
    rec["magic"] = head[:8].hex()
    return rec


def take(root):
    root = os.path.abspath(root)
    files = {}
    for d, dirs, names in os.walk(root):
        rel_d = os.path.relpath(d, root)
        dirs[:] = [x for x in dirs if os.path.normpath(os.path.join(rel_d, x)) not in SKIP_DIRS and x not in SKIP_DIRS]
        for n in names:
            p = os.path.join(d, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            rel = os.path.relpath(p, root)
            if stat.S_ISLNK(st.st_mode):
                try:
                    files[rel] = {"link": os.readlink(p), "mode": 0o777, "uid": st.st_uid, "gid": st.st_gid, "size": 0, "mtime": int(st.st_mtime)}
                except OSError:
                    pass
            elif stat.S_ISREG(st.st_mode):
                files[rel] = describe(p, st)
    # keep the text of the places attackers use, so a later check can show exactly which lines are new
    text = {}
    for rel, rec in files.items():
        if "link" not in rec and rec["size"] < 200_000 and rel != "etc/shadow" and persistence(rel):
            try:
                with open(os.path.join(root, rel), "rb") as fh:
                    text[rel] = fh.read().decode("utf-8", "replace")
            except OSError:
                pass
    return {"tool": "file-sentry", "root": root, "files": files, "text": text}


def save(snap, path):
    with gzip.open(path, "wt") as fh:
        json.dump(snap, fh)


def load(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as fh:
        return json.load(fh)
