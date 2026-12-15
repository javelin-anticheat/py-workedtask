# py-workedtask

Minimal Javelin anti-cheat samples for Windows (C++) and Python.

## Integrity verification (issue #4)

### Python (`anti_cheat.py`)

Compute SHA-256 of the script file and compare with `JAVELIN_EXPECTED_SHA256` when set.

```bash
# Print digest to bake into CI / packaging
python3 anti_cheat.py --print-hash

# Enforce at runtime (exit code 3 on mismatch)
export JAVELIN_EXPECTED_SHA256="$(python3 anti_cheat.py --print-hash)"
python3 anti_cheat.py
```

### C++ (`AntiCheat.cpp`)

- Optional **SHA-256** of the running executable via environment variable `JAVELIN_EXPECTED_SHA256` (64 hex chars), or compile-time macro `JAVELIN_EXPECTED_SHA256`.
- Optional **CRC32** via compile-time `JAVELIN_EXPECTED_CRC32` (existing behavior).
- Print executable SHA-256: `AntiCheat.exe --print-hash`
- Integrity failures use exit code **3**.

Example build (MSVC):

```bat
cl /EHsc /DJAVELIN_EXPECTED_CRC32=0x12345678 AntiCheat.cpp /Fe:AntiCheat.exe
```

Set SHA-256 at runtime:

```bat
set JAVELIN_EXPECTED_SHA256=<output of AntiCheat.exe --print-hash>
AntiCheat.exe
```

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest tests/ -q
```
