# py-workedtask

Javelin Project worked task: a minimal anti-cheat guard with a C++ and a
Python implementation. Both detect debuggers and suspicious processes, and
both support an **optional integrity verification** that detects tampering
by hashing the running executable/script and comparing it to a trusted
baseline (issue #4).

## Files

| File | Description |
| --- | --- |
| `AntiCheat.cpp` | C++ guard: debugger detection, suspicious process scan, self-integrity (CRC32 + SHA-256). |
| `anticheat.py` | Python guard: same checks, plus SHA-256 self-integrity of the script. |
| `make_hash.py` | Prints the SHA-256/CRC32 baselines of a file and the commands that enable the guard; can emit a C header with the build-time constants. |
| `tests/test_integrity.py` | Regression tests (Python always runs; C++ tests auto-skip without a compiler). |

## C++: build and run

```sh
# MinGW-w64 / g++ (Linux and Windows)
g++ -std=c++17 -O2 AntiCheat.cpp -o anticheat

# MSVC (Windows)
cl /std:c++17 /EHsc /O2 AntiCheat.cpp
```

```
$ ./anticheat
[Javelin AntiCheat] starting checks...
[Javelin AntiCheat] All clear. Continue.
```

## Python: run

```
$ python anticheat.py
[Javelin AntiCheat] starting checks...
[Javelin AntiCheat] integrity check skipped (JAVELIN_EXPECTED_SHA256 not set).
[Javelin AntiCheat] All clear. Continue.
```

## Integrity Verification

Optional tamper detection for both implementations. The guard is
**opt-in**: it is disabled until you configure an expected value, and a
non-matching hash results in a **guarded exit with code 3**.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | all checks passed (integrity skipped when not configured) |
| `3` | integrity failure: hash mismatch, malformed expected value, or unreadable executable/script (guarded exit) |
| `0xDEB` (3563) | debugger detected |
| `0xBAD` (4765) | suspicious process detected |

### Python: how to set the expected value

The script computes the SHA-256 of **its own file** and compares it to the
`JAVELIN_EXPECTED_SHA256` environment variable.

1. Print the script's current baseline:

   ```sh
   $ python anticheat.py --print-sha256
   3f2a...9c
   ```

2. Set the environment variable to that digest:

   ```sh
   # Linux/macOS
   export JAVELIN_EXPECTED_SHA256=3f2a...9c
   # Windows (PowerShell)
   $env:JAVELIN_EXPECTED_SHA256="3f2a...9c"
   ```

3. Run. A matching digest passes; a mismatched one exits with code 3:

   ```
   $ python anticheat.py
   [Javelin AntiCheat] starting checks...
   [Javelin AntiCheat] SHA-256 integrity OK (3f2a...9c).
   [Javelin AntiCheat] All clear. Continue.

   $ # after tampering with the script:
   $ python anticheat.py
   [Javelin AntiCheat] starting checks...
   [Javelin AntiCheat] SHA-256 mismatch (expected 3f2a...9c, got aa11...ff).
   [Javelin AntiCheat] Integrity check failed. Exiting.
   $ echo $?
   3
   ```

`make_hash.py` does steps 1-2 in one go (also useful for the C++ side):

```sh
$ python make_hash.py anticheat.py
file:   anticheat.py (6686 bytes)
sha256: 3f2a...9c
crc32:  0x1A2B3C4D
...ready-to-paste commands...
```

### C++: how to set the expected value

The executable computes CRC32 and/or SHA-256 of the **running executable**
and compares to build-time constants injected at compile time:

- `JAVELIN_EXPECTED_SHA256` — 64-hex-char string macro (optional)
- `JAVELIN_EXPECTED_CRC32` — 32-bit macro (optional; `0` disables, the default)

1. Build a plain baseline and print its hashes:

   ```sh
   g++ -std=c++17 -O2 AntiCheat.cpp -o anticheat
   $ ./anticheat --print-hash
   path:   /home/user/anticheat
   crc32:  0x1A2B3C4D
   sha256: 9c...3f2a
   ```

   (`make_hash.py anticheat` prints the same values plus the exact rebuild
   commands.)

2. Rebuild with the build-time constant:

   ```sh
   g++ -std=c++17 -O2 -DJAVELIN_EXPECTED_SHA256="9c...3f2a" AntiCheat.cpp -o anticheat
   # and/or
   g++ -std=c++17 -O2 -DJAVELIN_EXPECTED_CRC32=0x1A2B3C4D AntiCheat.cpp -o anticheat
   ```

   or generate a constants header and include it:

   ```sh
   python make_hash.py anticheat --header javelin_integrity.h
   g++ -std=c++17 -O2 -include javelin_integrity.h AntiCheat.cpp -o anticheat
   ```

3. Run. With a constant set, a mismatch (or an unreadable executable)
   exits with the guarded code 3:

   ```
   $ ./anticheat
   [Javelin AntiCheat] starting checks...
   [Javelin AntiCheat] Integrity check failed (SHA-256 mismatch). Exiting.
   $ echo $?
   3
   ```

### Self-hash circularity (read this)

Embedding a hash **in** the file being hashed changes the file, so a sealed
build's own hash differs from the printed baseline. The build-time constant
therefore anchors the *previous* build; the guard's job is to fail closed
on any drift of the running executable. A byte-level post-build "seal" can
close the loop for CRC32 only (not for SHA-256) and is out of scope here.
CRC32 detects changes but is not cryptographic; use SHA-256 when you need
collision resistance.

## Tests

```sh
python -m unittest discover -s tests -v
```

Python tests run anywhere (standard library only). The C++ tests compile
`AntiCheat.cpp` with whatever compiler they find (`g++`/`clang++`/`c++`,
MSVC `cl`, or `$JAVELIN_CXX`) and verify, among other things, that the C++
self-hash matches an independently computed Python hash of the same binary,
and that a mismatched build-time constant exits with the guarded code 3.

## Portability notes (vs. the original source)

- Added `#include <cstdint>` (the original relied on MSVC transitively
  providing `uint32_t`).
- `readFile` now takes a UTF-8 `std::string` path (libstdc++ has no
  `std::wstring` overload of `std::ifstream`); the wide path from
  `GetModuleFileNameW` is converted with `WideCharToMultiByte`.
- The PEB anti-debug fallback uses MSVC intrinsics and is guarded with
  `#ifdef _MSC_VER`; `IsDebuggerPresent` covers the other toolchains.
- The executable path buffer is 32 KiB and a truncated result is treated as
  a failure (fail closed) instead of hashing the wrong file.
- Fixed the invalid `0xCRC` literal in the integrity failure path (the
  original did not compile); all guarded exits are now named constants.
