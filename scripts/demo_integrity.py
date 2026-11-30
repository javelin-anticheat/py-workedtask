#!/usr/bin/env python3
"""Deterministic integrity demo: pass with the real hash, fail with a wrong hash.

Produces text evidence suitable for pasting into a PR. Replace with a screen
recording if the maintainer requires a video artifact.
"""
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "anti_cheat.py"


def run(env_hash: str) -> int:
    env = os.environ.copy()
    env["JAVELIN_EXPECTED_SHA256"] = env_hash
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
    )
    print(f"$ JAVELIN_EXPECTED_SHA256={env_hash} python anti_cheat.py")
    print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)
    print(f"exit={result.returncode}\n")
    return result.returncode


if __name__ == "__main__":
    real = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
    print(f"script={SCRIPT}\nsha256={real}\n")
    good = run(real)
    bad = run("0" * 64)
    if good != 0 or bad != 10:
        raise SystemExit(1)
    print("DEMO_OK: expected pass and guarded failure both observed")
