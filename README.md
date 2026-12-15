# py-workedtask

Javelin Project - Minimal Anti-Cheat guards (C++ and Python) with optional
self-integrity verification.

## Components

- `AntiCheat.cpp` - C++ implementation: debugger detection, suspicious process
  scan and self-integrity checks using **CRC32** and **SHA-256** over the
  running executable.
- `anti_cheat.py` - Python implementation: **SHA-256** self-integrity check of
  the script file against `JAVELIN_EXPECTED_SHA256`.

## How to set the expected values

### C++ (`AntiCheat.cpp`)

1. Build the executable once:

   ```sh
   g++ -O2 -std=c++17 AntiCheat.cpp -o anticheat
   ```

2. Print the hashes of the built executable:

   ```sh
   ./anticheat --print-hash
   # sha256=<64 hex chars>
   # crc32=0x<8 hex chars>
   ```

3. Rebuild embedding the expected value at build time:

   ```sh
   # SHA-256 (recommended)
   g++ -O2 -std=c++17 -DJAVELIN_EXPECTED_SHA256='"<sha256 from step 2>"' AntiCheat.cpp -o anticheat
   # CRC32 (legacy)
   g++ -O2 -std=c++17 -DJAVELIN_EXPECTED_CRC32=0x<CRC32 from step 2> AntiCheat.cpp -o anticheat
   ```

   When a hash is embedded, the binary changes, so compute the constant for the
   final build (e.g. hash the payload/build output and inject the constant in a
   post-build step, or sign the artifact). If the expected value is left unset
   (`0u` / `""`), the corresponding integrity check is skipped (optional).

4. On mismatch the program prints `Integrity check failed (...). Exiting.` and
   exits with `0x5A` for SHA-256 (the legacy CRC32 path keeps `0xCRC`).

### Python (`anti_cheat.py`)

```sh
# 1. Print the script hash
python anti_cheat.py --print-hash
# sha256=<64 hex chars>

# 2. Run with the expected hash in the environment
export JAVELIN_EXPECTED_SHA256=<sha256 from step 1>
python anti_cheat.py
```

- If `JAVELIN_EXPECTED_SHA256` is unset the check is skipped.
- On mismatch the script exits with code `3` and prints
  `Integrity check failed (SHA-256 mismatch). Exiting.`

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | OK |
| `0xDEB` (C++) | Debugger detected |
| `0xBAD` (C++) | Suspicious process detected |
| `0x5A` (C++) / `3` (Python) | Self-integrity SHA-256 mismatch |
| `2` (Python) | Could not read the script file |
