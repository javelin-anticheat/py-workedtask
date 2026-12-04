#!/usr/bin/env python3
"""Javelin Python guard: optional SHA-256 self-integrity check.

Set JAVELIN_EXPECTED_SHA256 to the hex SHA-256 of this script (or the script
you want to protect). If the value is set and does not match the current file,
the process exits with a guarded, non-zero code.
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_integrity(script_path: Path | None = None, expected: str | None = None) -> bool:
    """Return True when integrity is OK (or no expected hash configured)."""
    expected = (os.environ.get("JAVELIN_EXPECTED_SHA256") if expected is None else expected) or ""
    expected = expected.strip().lower()
    if not expected:
        return True
    path = script_path or Path(__file__).resolve()
    actual = sha256_file(path)
    return actual == expected


def guarded_exit(message: str, code: int = 0xBAD) -> "None":
    sys.stderr.write(f"[Javelin AntiCheat] {message}\n")
    raise SystemExit(code)


def require_integrity(script_path: Path | None = None, expected: str | None = None) -> None:
    if not verify_integrity(script_path=script_path, expected=expected):
        guarded_exit("Integrity check failed (SHA-256 mismatch). Exiting.")


def main() -> int:
    require_integrity()
    print("[Javelin AntiCheat] All clear. Continue.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
