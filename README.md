# py-workedtask

Javelin Project — minimal workedtask: anti-cheat guards + integrity verification.

| File | Role |
|---|---|
| `AntiCheat.cpp` | Native guard: debugger detection, suspicious-process scan, **SHA-256 self-integrity** of the running executable (seal-based), legacy CRC32 baseline. |
| `anti_cheat.py` | Python guard: **SHA-256 of the script file** vs `JAVELIN_EXPECTED_SHA256`. |
| `tests/test_integrity.py` | Regression tests for both sides (C++ tests skipped when no compiler). |

## Integrity verification

### C++ — executable self-integrity

The running executable carries a trailer:

```
[JAVELIN-INTEG]<64 hex chars>
```

The 64 hex chars are the SHA-256 of the executable **with that field zeroed**, so
stamping the field never changes the digest (this solves the self-hash
circularity of a plain build-time constant: the constant cannot be compiled into
the binary it hashes). Verification is optional — an executable with no trailer
runs with the check disabled.

**Setting the expected value (seal flow):**

```sh
# 1. Build
clang++ -std=c++17 -o javelin-anticheat AntiCheat.cpp        # or cl /EHsc AntiCheat.cpp

# 2. Seal (once per build, before shipping — run on the built binary)
./javelin-anticheat --seal            # patches the trailer in place, prints the hash

# 3. Ship. At runtime the guard verifies itself:
./javelin-anticheat
# [Javelin AntiCheat] starting checks...
# [Javelin AntiCheat] Integrity OK (SHA-256 356e7261776dd8eb…).
# [Javelin AntiCheat] All clear. Continue.
```

`--seal` is idempotent (re-sealing a sealed binary recomputes the same hash,
which also repairs the trailer after legitimate relinking). `--print-hash`
reports path, sealed state, SHA-256, and CRC32 for inspection.

**Exit codes:**

| Code | Meaning |
|---|---|
| `0` | All clear (or integrity check disabled while unsealed) |
| `0xDEB` (235) | Debugger detected |
| `0xBAD` (173) | Suspicious process detected |
| `0xC1C` (28) | SHA-256 integrity mismatch — tampered binary |

*POSIX masks exit statuses to the low 8 bits, so `0xC1C` surfaces as `28`;
Windows preserves the full value.*

**Legacy CRC32 baseline:** compile with `-DJAVELIN_EXPECTED_CRC32=0x12345678`
to also run a whole-image CRC32 check against a build-time constant. CRC32 is
change detection, not an integrity primitive (collisions are easy) — prefer the
seal flow; both can be combined.

### Python — script integrity

The guard hashes its own file (chunked SHA-256) and compares against the
`JAVELIN_EXPECTED_SHA256` environment variable using a constant-time compare.
Unset (or empty) → check skipped. Malformed or non-matching → guarded exit `3`.

**Setting the expected value:**

```sh
# 1. Compute the hash of the script you are about to ship
export JAVELIN_EXPECTED_SHA256=$(python3 anti_cheat.py --print-hash)

# 2. Run the guard (e.g., from a launcher/service that exports the env var)
python3 anti_cheat.py
# [Javelin] Script integrity OK (fa6b6f18e405cd1e…).
```

Note: any edit to `anti_cheat.py` changes its hash — re-run `--print-hash`
after every change (or pin the hash in your deploy config / CI).

Helpers: `--print-hash [--file PATH]` prints a SHA-256; `--file PATH` hashes /
verifies an arbitrary file instead of the script itself (used by the tests).

## Tests

```sh
python3 tests/test_integrity.py
# Ran 17 tests ... OK
```

Covers: Python match / mismatch / malformed / unset-empty / uppercase / tamper /
`--file`; C++ build, SHA-256 known-answer vs `hashlib`, unsealed skip, seal,
sealed pass, append-tamper, seal-field corruption, re-seal recovery, seal
idempotency. C++ tests skip automatically without `clang++`/`g++`/`c++`.