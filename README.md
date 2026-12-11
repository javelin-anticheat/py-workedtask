# py-workedtask
## Python integrity verification (`javelin_integrity_check.py`)

Verifies at startup that the running Python script (or frozen executable)
has not been tampered with, mirroring the CRC32 self-integrity check in
`AntiCheat.cpp`:

1. Hashes the target file with SHA-256, reading it in 64 KiB chunks.
2. Compares the digest, in constant time (`hmac.compare_digest`), with the
   expected value in the `JAVELIN_EXPECTED_SHA256` environment variable.
3. If the variable is unset the check is skipped. On mismatch the caller
   should exit non-zero.

Exit codes: `0` passed/skipped, `3` hash mismatch, `4` file read error,
`5` malformed expected hash.

```python
import sys
from javelin_integrity_check import verify_integrity

if __name__ == "__main__":
    code = verify_integrity()
    if code != 0:
        sys.exit(code)
```

Tests: `python3 -m pytest tests/ -q`
