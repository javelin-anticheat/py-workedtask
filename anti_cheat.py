#!/usr/bin/env python3
"""Javelin anti-cheat helpers: optional SHA-256 script integrity verification."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

EXIT_INTEGRITY_FAILURE = 3
ENV_EXPECTED_SHA256 = "JAVELIN_EXPECTEQSHA256"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_script_integrity(script_path: Path, expected: str | None) -> int:
    if not expected:
        return 0

    expected_norm = expected.strip().lower()
    if len(expected_norm) != 64 or any(c not in "0123456789abcdef" for c in expected_norm):
        print(
            "[Javelin AntiCheat] Invalid JAVELIN_EXPECTED_SHA256 (need 64 hex chars).",
            file=sys.stderr,
        )
        return EXIT_INTEGRITY_FAILURE

    actual = sha256_file(script_path)
    if actual != expected_norm:
        print("[Javelin AntiCheat] Integrity check failed (SHA-256 mismatch).", file=sys.stderr)
        print(f"[Javelin AntiCheat] expected={expected_norm}", file=sys.stderr)
        print(f"[Javelin AntiCheat] actual={actual}", file=sys.stderr)
        return EXIT_INTEGRITY_FAILURE

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Javelin script integrity verification")
    parser.add_argument(
        "--print-hash",
        action="store_true",
        help="Print SHA-256 of this script and exit successfully",
    )
    parser.add_argument(
        "--script",
        type=Path,
        default=Path(__file__).resolve(),
        help="Script file to hash (defaults to this file)",
    )
    args = parser.parse_args(argv)

    script_path = args.script.resolve()
    if not script_path.is_file():
        print(f"[Javelin AntiCheat] Script not found: {script_path}", file=sys.stderr)
        return EXIT_INTEGRITY_FAILURE

    digest = sha256_file(script_path)
    if args.print_hash:
        print(digest)
        return 0

    expected = os.environ.get(ENV_EXPECTED_SHA256)
    return verify_script_integrity(script_path, expected)


if __name__ == "__main__":
    raise SystemExit(main())
