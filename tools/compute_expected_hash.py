#!/usr/bin/env python3
"""Compute a SHA-256 baseline for a Javelin executable or script."""
import hashlib
import sys
from pathlib import Path

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python compute_expected_hash.py <file>")
    p = Path(sys.argv[1])
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    print(h.hexdigest())
