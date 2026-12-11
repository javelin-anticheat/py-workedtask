#!/usr/bin/env python3
"""Javelin integrity check: verify the SHA-256 of the running script/executable.

Set the ``JAVELIN_EXPECTED_SHA256`` environment variable (64 hex characters)
to turn the check on. If it is unset or empty, the check is skipped.

Exit codes:
    0 = check passed, or check skipped (no expected hash configured)
    3 = hash mismatch (the file on disk does not match the expected hash)
    4 = file read error (the target file could not be read)
    5 = bad expected value (``JAVELIN_EXPECTED_SHA256`` is not 64 hex chars)

Usage from a Python entry point::

    import sys
    from javelin_integrity_check import verify_integrity

    if __name__ == "__main__":
        code = verify_integrity()
        if code != 0:
            sys.exit(code)
        ...  # rest of the program

Or run this file directly to check a specific file::

    JAVELIN_EXPECTED_SHA256=<hash> python3 javelin_integrity_check.py [path]
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import sys

ENV_VAR = "JAVELIN_EXPECTED_SHA256"
CHUNK_SIZE = 64 * 1024  # 64 KiB

EXIT_OK = 0
EXIT_MISMATCH = 3
EXIT_IO_ERROR = 4
EXIT_BAD_CONFIG = 5

_HEX64 = re.compile(r"[0-9a-f]{64}")

log = logging.getLogger("javelin.integrity")


def sha256_file(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the SHA-256 hex digest of *path*, read in fixed-size chunks.

    Chunked reading keeps memory use constant regardless of file size, which
    matters when the target is a large frozen executable.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def current_target() -> str:
    """Return the file that should be hashed.

    For a frozen app (e.g. PyInstaller) that is the executable itself;
    otherwise it is the ``__main__`` script that is currently running.
    """
    if getattr(sys, "frozen", False):
        return os.path.realpath(sys.executable)
    main_file = getattr(sys.modules.get("__main__"), "__file__", None) or __file__
    return os.path.realpath(main_file)


def verify_integrity(path: str | None = None) -> int:
    """Compare the target file's SHA-256 with ``JAVELIN_EXPECTED_SHA256``.

    Returns one of the ``EXIT_*`` codes described in the module docstring.
    The comparison uses :func:`hmac.compare_digest` so it does not leak
    timing information about how many leading characters matched.
    """
    expected = os.environ.get(ENV_VAR, "").strip().lower()
    if not expected:
        log.info("%s is not set; skipping integrity check.", ENV_VAR)
        return EXIT_OK

    if not _HEX64.fullmatch(expected):
        log.error(
            "%s must be 64 hex characters; got %d characters.",
            ENV_VAR,
            len(expected),
        )
        return EXIT_BAD_CONFIG

    target = path if path is not None else current_target()
    try:
        actual = sha256_file(target)
    except OSError as exc:
        log.error("Could not read %s for integrity check: %s", target, exc)
        return EXIT_IO_ERROR

    if hmac.compare_digest(actual, expected):
        log.info("Integrity check passed for %s.", target)
        return EXIT_OK

    log.error(
        "Integrity check FAILED for %s: expected %s, got %s.",
        target,
        expected,
        actual,
    )
    return EXIT_MISMATCH


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = sys.argv[1:] if argv is None else argv
    path = args[0] if args else None
    return verify_integrity(path)


if __name__ == "__main__":
    raise SystemExit(main())
