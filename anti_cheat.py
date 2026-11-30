#!/usr/bin/env python3
"""Optional integrity verification and basic anti-cheat guards for Javelin.

Usage:
  set JAVELIN_EXPECTED_SHA256=<sha256 of anti_cheat.py>
  python anti_cheat.py

Exit codes:
  0  all clear (or integrity skipped when no expected hash is configured)
  10 integrity mismatch
  11 debugger detected
  12 suspicious process detected
  13 invalid configuration
"""
from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Mapping, Optional, Tuple

TAG = "[Javelin AntiCheat] "
EXPECTED_ENV = "JAVELIN_EXPECTED_SHA256"
SUSPICIOUS = {
    "cheatengine.exe", "cheat engine.exe", "ollydbg.exe", "x64dbg.exe",
    "x32dbg.exe", "httpdebuggerui.exe", "ida.exe", "ida64.exe",
    "scylla.exe", "processhacker.exe",
}

EXIT_OK = 0
EXIT_INTEGRITY = 10
EXIT_DEBUGGER = 11
EXIT_PROCESS = 12
EXIT_CONFIG = 13


def sha256_file(path: os.PathLike | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_hash(value: str) -> str:
    v = value.strip().lower()
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("expected SHA-256 hash must be 64 hexadecimal characters")
    return v


def expected_hash(env: Mapping[str, str]) -> Optional[str]:
    raw = env.get(EXPECTED_ENV, "").strip()
    if not raw:
        return None
    return normalize_hash(raw)


def check_integrity(
    script_path: os.PathLike | str,
    expected: Optional[str],
) -> Tuple[bool, str]:
    if expected is None:
        return True, "integrity check skipped (no expected hash configured)"
    actual = sha256_file(script_path)
    if actual != expected:
        return False, f"integrity mismatch: expected {expected}, got {actual}"
    return True, "SHA-256 integrity OK"


def debugger_present() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.kernel32.IsDebuggerPresent())
    except Exception:
        return False


def running_process_names() -> Iterable[str]:
    system = platform.system()
    try:
        if system == "Windows":
            out = subprocess.check_output(
                ["tasklist", "/fo", "csv", "/nh"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            for line in out.splitlines():
                if line.startswith('"'):
                    yield line.split(",", 1)[0].strip('"').lower()
        else:
            for entry in Path("/proc").iterdir():
                if entry.name.isdigit():
                    try:
                        yield (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                    except OSError:
                        continue
    except (OSError, subprocess.SubprocessError):
        return


def suspicious_process_present(names: Optional[Iterable[str]] = None) -> bool:
    names = list(names if names is not None else running_process_names())
    return any(n.strip().lower() in SUSPICIOUS for n in names)


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    script = Path(argv[0]) if argv else Path(__file__).resolve()

    print(f"{TAG}starting checks...")
    try:
        expected = expected_hash(os.environ)
    except ValueError as exc:
        print(f"{TAG}{exc}", file=sys.stderr)
        return EXIT_CONFIG

    ok, msg = check_integrity(script, expected)
    print(f"{TAG}{msg}")
    if not ok:
        return EXIT_INTEGRITY

    if debugger_present():
        print(f"{TAG}Debugger detected. Exiting.", file=sys.stderr)
        return EXIT_DEBUGGER

    if suspicious_process_present():
        print(f"{TAG}Suspicious process detected. Exiting.", file=sys.stderr)
        return EXIT_PROCESS

    print(f"{TAG}All clear. Continue.")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
