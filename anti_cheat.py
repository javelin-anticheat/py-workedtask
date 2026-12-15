#!/usr/bin/env python3
"""Javelin Project - Python anti-cheat helper with self-integrity (SHA-256).

Computes the SHA-256 of this script file and compares it with the value in the
JAVELIN_EXPECTED_SHA256 environment variable. If the variable is not set, the
check is skipped (matching the optional behaviour of the C++ implementation).

Usage:
    python anti_cheat.py               # run checks
    python anti_cheat.py --print-hash  # print this script's SHA-256 and exit

Exit codes:
    0  OK
    3  integrity check failed (SHA-256 mismatch)
    2  could not read the script file
"""
import hashlib
import hmac
import os
import sys

TAG = "[Javelin AntiCheat] "
EXIT_SHA_MISMATCH = 3
EXIT_IO_ERROR = 2


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_script(path: str, expected_hex: str) -> bool:
    """Return True when the file hash matches expected_hex (constant time)."""
    if len(expected_hex) != 64:
        return False
    try:
        current = sha256_file(path)
    except OSError:
        return False
    return hmac.compare_digest(current.lower(), expected_hex.lower())


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    script_path = os.path.abspath(__file__)

    if "--print-hash" in argv:
        try:
            print("sha256=" + sha256_file(script_path))
        except OSError as exc:
            print(TAG + "Could not read own script: %s" % exc, file=sys.stderr)
            return EXIT_IO_ERROR
        return 0

    print(TAG + "starting checks...")

    expected = os.environ.get("JAVELIN_EXPECTED_SHA256", "").strip()
    if expected:
        if not verify_script(script_path, expected):
            print(TAG + "Integrity check failed (SHA-256 mismatch). Exiting.", file=sys.stderr)
            return EXIT_SHA_MISMATCH
        print(TAG + "Integrity check passed (SHA-256).")
    else:
        print(TAG + "JAVELIN_EXPECTED_SHA256 not set: integrity check skipped.")

    print(TAG + "All clear. Continue.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
