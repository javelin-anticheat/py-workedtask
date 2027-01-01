"""Javelin Project - Minimal Anti-Cheat guards (Python implementation).

Features:
  - Debugger / trace hook detection (`sys.gettrace`, `sys.monitoring`)
  - Optional suspicious process scan (Windows `tasklist` / POSIX `ps` best-effort)
  - Optional script self-integrity check via SHA-256 against `JAVELIN_EXPECTED_SHA256`
  - Build/release helpers (`--print-sha256`, `--compute-cpp-hash`, `--stamp-exe`)
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable

TAG = "[Javelin AntiCheat] "
ENV_EXPECTED_SHA256 = "JAVELIN_EXPECTED_SHA256"

EXIT_OK = 0
EXIT_DEBUGGER = 0xEB
EXIT_SUSPICIOUS_PROC = 0xAD
EXIT_INTEGRITY_FAILED = 0x49  # 'I' (73) - guarded non-zero exit across Windows & POSIX

SUSPICIOUS_PROCESSES: tuple[str, ...] = (
    "cheatengine.exe",
    "ollydbg.exe",
    "x64dbg.exe",
    "httpdebuggerui.exe",
    "ida.exe",
    "ida64.exe",
    "scylla.exe",
    "processhacker.exe",
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CPP_SEAL_PREFIX = b"JAVELIN_SHA256:"


def compute_file_sha256(path: str | os.PathLike[str] | None = None) -> str:
    """Computes the lowercase hex SHA-256 digest of `path` (defaults to this script file)."""
    target = Path(path).resolve() if path is not None else Path(__file__).resolve()
    hasher = hashlib.sha256()
    with target.open("rb") as fp:
        while True:
            chunk = fp.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_script_integrity(
    script_path: str | os.PathLike[str] | None = None,
    expected_sha256: str | None = None,
) -> tuple[bool, str]:
    """Verifies script SHA-256 against `expected_sha256` or `os.environ['JAVELIN_EXPECTED_SHA256']`.

    If the environment variable is unset or empty, integrity checking is treated as
    disabled (optional) and `(True, "skipped")` is returned.
    """
    raw_expected = (
        expected_sha256
        if expected_sha256 is not None
        else os.environ.get(ENV_EXPECTED_SHA256, "")
    )
    cleaned_expected = raw_expected.strip().lower()
    if not cleaned_expected:
        return True, "Integrity check skipped (JAVELIN_EXPECTED_SHA256 not set)."

    if not _HEX64_RE.fullmatch(cleaned_expected):
        return False, (
            f"Integrity check failed (invalid {ENV_EXPECTED_SHA256} format; "
            "expected 64 hexadecimal characters)."
        )

    try:
        actual = compute_file_sha256(script_path).lower()
    except OSError as exc:
        return False, f"Integrity check failed (unable to read script: {exc})."

    if not hmac.compare_digest(actual, cleaned_expected):
        return False, "Integrity check failed (SHA-256 mismatch)."

    return True, f"Integrity verified (SHA-256={actual})."


def compute_cpp_invariant_sha256(exe_path: str | os.PathLike[str]) -> str:
    """Computes the slot-normalized SHA-256 of a compiled `AntiCheat.exe` binary."""
    raw = bytearray(Path(exe_path).read_bytes())
    plen = len(_CPP_SEAL_PREFIX)
    idx = 0
    while True:
        found = raw.find(_CPP_SEAL_PREFIX, idx)
        if found < 0 or found + plen + 64 > len(raw):
            break
        raw[found + plen : found + plen + 64] = b"0" * 64
        idx = found + plen + 64
    return hashlib.sha256(raw).hexdigest()


def stamp_cpp_executable(exe_path: str | os.PathLike[str]) -> str:
    """Stamps the invariant SHA-256 digest into `kEmbeddedSha256Slot` inside `AntiCheat.exe`."""
    target = Path(exe_path)
    raw = bytearray(target.read_bytes())
    plen = len(_CPP_SEAL_PREFIX)
    positions: list[int] = []
    idx = 0
    while True:
        found = raw.find(_CPP_SEAL_PREFIX, idx)
        if found < 0 or found + plen + 64 > len(raw):
            break
        positions.append(found)
        raw[found + plen : found + plen + 64] = b"0" * 64
        idx = found + plen + 64
    if not positions:
        raise ValueError(f"Sentinel {_CPP_SEAL_PREFIX!r} not found in {target}")
    digest = hashlib.sha256(raw).hexdigest().encode("ascii")
    for pos in positions:
        raw[pos + plen : pos + plen + 64] = digest
    target.write_bytes(bytes(raw))
    return digest.decode("ascii")


def check_debugger() -> bool:
    """Returns True if an active Python trace/debugger hook is attached."""
    if sys.gettrace() is not None:
        return True
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is not None:
        try:
            if monitoring.get_tool(monitoring.DEBUGGER_ID) is not None:
                return True
        except Exception:
            pass
    return False


def check_suspicious_processes(
    suspicious: Iterable[str] = SUSPICIOUS_PROCESSES,
) -> bool:
    """Best-effort check for known reverse-engineering / memory-tampering tools."""
    bad_set = {p.lower() for p in suspicious}
    try:
        if os.name == "nt":
            cp = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            for line in (cp.stdout or "").splitlines():
                if line.startswith('"'):
                    proc_name = line.split('"', 2)[1].strip().lower()
                    if proc_name in bad_set:
                        return True
        else:
            cp = subprocess.run(
                ["ps", "-eo", "comm"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            for line in (cp.stdout or "").splitlines():
                if os.path.basename(line.strip()).lower() in bad_set:
                    return True
    except Exception:
        return False
    return False


def run_guards(
    script_path: str | os.PathLike[str] | None = None,
    skip_env_checks: bool = False,
) -> int:
    """Executes Javelin runtime guards and returns an exit code (0 on clear)."""
    print(f"{TAG}starting checks...")

    if not skip_env_checks:
        if check_debugger():
            print(f"{TAG}Debugger detected. Exiting.", file=sys.stderr)
            return EXIT_DEBUGGER
        if check_suspicious_processes():
            print(f"{TAG}Suspicious process detected. Exiting.", file=sys.stderr)
            return EXIT_SUSPICIOUS_PROC

    ok, detail = verify_script_integrity(script_path=script_path)
    if not ok:
        print(f"{TAG}{detail} Exiting.", file=sys.stderr)
        return EXIT_INTEGRITY_FAILED

    print(f"{TAG}All clear. Continue.")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Javelin Anti-Cheat Guard (Python)")
    parser.add_argument(
        "--print-sha256",
        action="store_true",
        help="Print the SHA-256 hash of this script for JAVELIN_EXPECTED_SHA256 and exit.",
    )
    parser.add_argument(
        "--compute-cpp-hash",
        metavar="EXE",
        help="Print the slot-invariant SHA-256 of a compiled AntiCheat executable.",
    )
    parser.add_argument(
        "--stamp-exe",
        metavar="EXE",
        help="Stamp the invariant SHA-256 seal into a compiled AntiCheat executable.",
    )
    parser.add_argument(
        "--integrity-only",
        action="store_true",
        help="Run only the script SHA-256 integrity guard.",
    )
    args = parser.parse_args(argv)

    if args.print_sha256:
        print(compute_file_sha256())
        return EXIT_OK
    if args.compute_cpp_hash:
        print(compute_cpp_invariant_sha256(args.compute_cpp_hash))
        return EXIT_OK
    if args.stamp_exe:
        digest = stamp_cpp_executable(args.stamp_exe)
        print(f"Stamped {args.stamp_exe} with SHA-256={digest}")
        return EXIT_OK

    return run_guards(skip_env_checks=args.integrity_only)


if __name__ == "__main__":
    sys.exit(main())
