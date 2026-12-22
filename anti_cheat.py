"""Optional SHA-256 self-integrity guard for Python entry points.

Set JAVELIN_EXPECTED_SHA256 to the lowercase hash of the deployed script. An
empty value deliberately disables the guard for development and test builds.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import sys


def script_sha256(path: pathlib.Path) -> str:
    """Return the SHA-256 digest of *path* without loading it all into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_self_integrity(path: pathlib.Path | None = None) -> bool:
    """Return False when a configured expected digest does not match the script."""
    expected = os.environ.get("JAVELIN_EXPECTED_SHA256", "").strip().lower()
    if not expected:
        return True
    if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
        return False
    target = path or pathlib.Path(__file__)
    return script_sha256(target) == expected


def guarded_main() -> int:
    if not verify_self_integrity():
        print("[Javelin AntiCheat] Integrity check failed (SHA-256 mismatch). Exiting.", file=sys.stderr)
        return 3
    print("[Javelin AntiCheat] Integrity check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(guarded_main())
