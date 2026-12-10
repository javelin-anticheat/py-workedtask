#!/usr/bin/env python3
"""Javelin Project - Python anti-cheat worked task.

Python mirror of AntiCheat.cpp: debugger detection, suspicious process
scan, and optional SHA-256 self-integrity verification of this script.

Integrity verification is opt-in (see README.md, "Integrity Verification"):

    1. python anticheat.py --print-sha256          # print this script's baseline
    2. export JAVELIN_EXPECTED_SHA256=<that hash>  # Windows: $env:JAVELIN_EXPECTED_SHA256=...
    3. python anticheat.py                         # guarded exit (code 3) on mismatch

Exit codes:
    0      all checks passed (integrity skipped when not configured)
    3      integrity guard: hash mismatch, malformed expected value, or
           unreadable script (guarded exit)
    0xDEB  (3563) debugger detected
    0xBAD  (4765) suspicious process detected
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import sys

TAG = "[Javelin AntiCheat] "
ENV_EXPECTED_SHA256 = "JAVELIN_EXPECTED_SHA256"

EXIT_OK = 0
EXIT_INTEGRITY = 3
EXIT_DEBUGGER = 0xDEB    # 3563
EXIT_BAD_PROCESS = 0xBAD # 4765

# Same list as AntiCheat.cpp (lower-cased executable names).
SUSPICIOUS_PROCESSES = {
    "cheatengine.exe",
    "ollydbg.exe",
    "x64dbg.exe",
    "httpdebuggerui.exe",
    "ida.exe",
    "ida64.exe",
    "scylla.exe",
    "processhacker.exe",
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path, chunk_size=65536):
    """Return the lowercase hex SHA-256 digest of *path* (streamed)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def script_path():
    """Absolute path of this script."""
    return os.path.realpath(__file__)


def verify_script_integrity(path=None, expected=None, verbose=True):
    """Compare the script's SHA-256 against the expected baseline.

    *path* is the file to hash (defaults to this script); *expected* is the
    expected hex digest (defaults to the JAVELIN_EXPECTED_SHA256 env var).

    Returns True when the check passes or is not configured (opt-in).
    Returns False when the expected value is malformed, the file is
    unreadable, or the digests differ.
    """
    if expected is None:
        expected = os.environ.get(ENV_EXPECTED_SHA256, "")
    expected = (expected or "").strip().lower()
    if not expected:
        if verbose:
            print("%s integrity check skipped (%s not set)." % (TAG, ENV_EXPECTED_SHA256))
        return True
    if not _SHA256_RE.match(expected):
        if verbose:
            print("%s malformed expected SHA-256 (need 64 hex chars)." % TAG)
        return False
    try:
        actual = sha256_file(path if path is not None else script_path())
    except OSError as exc:
        if verbose:
            print("%s could not read script: %s" % (TAG, exc))
        return False
    if not hmac.compare_digest(expected.encode("ascii"), actual.encode("ascii")):
        if verbose:
            print("%s SHA-256 mismatch (expected %s, got %s)." % (TAG, expected, actual))
        return False
    if verbose:
        print("%s SHA-256 integrity OK (%s)." % (TAG, actual))
    return True


def integrity_guard(path=None):
    """Fail-closed wrapper used by main(): guarded exit code 3 on failure."""
    if not verify_script_integrity(path=path):
        print("%s Integrity check failed. Exiting." % TAG, file=sys.stderr)
        sys.exit(EXIT_INTEGRITY)


def check_debugger():
    """Best-effort debugger detection (mirror of the C++ guard)."""
    if sys.gettrace() is not None or sys.getprofile() is not None:
        return True
    if os.name == "nt":
        try:
            return bool(ctypes.windll.kernel32.IsDebuggerPresent())
        except (OSError, AttributeError):
            pass
    return False


def _win32_process_names():
    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_char * 260),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_size_t]
    kernel32.Process32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32)]
    kernel32.Process32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32)]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    names = []
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == (1 << 64) - 1:
        return names
    entry = PROCESSENTRY32()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
    if not kernel32.Process32First(snap, ctypes.byref(entry)):
        kernel32.CloseHandle(snap)
        return names
    while True:
        names.append(entry.szExeFile.decode("mbcs", "replace").lower())
        if not kernel32.Process32Next(snap, ctypes.byref(entry)):
            break
    kernel32.CloseHandle(snap)
    return names


def _posix_process_names():
    names = []
    try:
        pids = os.listdir("/proc")
    except OSError:
        return names
    for pid in pids:
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/comm" % pid, "r") as f:
                names.append(f.read().strip().lower())
        except OSError:
            continue
    return names


def check_suspicious_processes():
    try:
        names = _win32_process_names() if os.name == "nt" else _posix_process_names()
    except Exception:
        return False
    return any(name in SUSPICIOUS_PROCESSES for name in names)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--print-sha256" in argv:
        print(sha256_file(script_path()))
        return EXIT_OK
    print("%s starting checks..." % TAG)
    if check_debugger():
        print("%s Debugger detected. Exiting." % TAG, file=sys.stderr)
        return EXIT_DEBUGGER
    if check_suspicious_processes():
        print("%s Suspicious process detected. Exiting." % TAG, file=sys.stderr)
        return EXIT_BAD_PROCESS
    integrity_guard()
    print("%s All clear. Continue." % TAG)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
