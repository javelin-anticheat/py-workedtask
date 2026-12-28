#!/usr/bin/env python3
"""anti_cheat.py — Javelin workedtask Python guard: script integrity verification.

Computes the SHA-256 of this script file at runtime and compares it against the
expected hash from the ``JAVELIN_EXPECTED_SHA256`` environment variable.

- Env var unset            -> check is skipped (verification is optional).
- Env var set and matching -> all clear.
- Env var set, malformed,
  or not matching          -> guarded exit with code 3.

Usage:
    export JAVELIN_EXPECTED_SHA256=$(python3 anti_cheat.py --print-hash)
    python3 anti_cheat.py

    python3 anti_cheat.py --print-hash   # print this file's SHA-256 (for setup)
    python3 anti_cheat.py --file PATH    # hash/verify an arbitrary file
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import sys

EXPECTED_SHA256_ENV = "JAVELIN_EXPECTED_SHA256"
CHUNK_SIZE = 1 << 20  # 1 MiB
EXIT_INTEGRITY_FAILURE = 3
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def script_sha256(path: str | None = None) -> str:
    """Return the hex SHA-256 of the script file, read in chunks."""
    path = path or os.path.realpath(__file__)
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_integrity(expected: str, path: str | None = None) -> None:
    """Raise SystemExit(3) unless the file's SHA-256 matches ``expected``.

    ``expected`` must be 64 hex digits; anything else is treated as a
    misconfigured guard and also fails (a garbage expected value should not
    silently pass or crash with a traceback).
    """
    actual = script_sha256(path)
    if not _SHA256_RE.match(expected):
        print(
            f"[Javelin] {EXPECTED_SHA256_ENV} is malformed "
            f"(expected 64 hex characters, got {len(expected)}): "
            f"{expected!r}",
            file=sys.stderr,
        )
        sys.exit(EXIT_INTEGRITY_FAILURE)
    if not hmac.compare_digest(actual, expected.lower()):
        print(
            f"[Javelin] Script integrity check failed.\n"
            f"  expected: {expected.lower()}\n"
            f"  actual:   {actual}",
            file=sys.stderr,
        )
        sys.exit(EXIT_INTEGRITY_FAILURE)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--print-hash",
        action="store_true",
        help="print the SHA-256 of the script and exit (build/setup helper)",
    )
    parser.add_argument(
        "--file",
        default=None,
        help="file to hash/verify instead of this script (testing helper)",
    )
    args = parser.parse_args(argv)

    target = args.file or os.path.realpath(__file__)

    if args.print_hash:
        print(script_sha256(target))
        return 0

    expected = os.environ.get(EXPECTED_SHA256_ENV)
    if expected is None or expected.strip() == "":
        print("[Javelin] JAVELIN_EXPECTED_SHA256 not set; skipping integrity check.")
        return 0

    verify_integrity(expected.strip(), target)
    print(f"[Javelin] Script integrity OK ({script_sha256(target)[:16]}…).")
    return 0


if __name__ == "__main__":
    sys.exit(main())