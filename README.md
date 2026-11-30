# py-workedtask

## Anti-cheat and integrity guards

`AntiCheat.cpp` (Windows) and `anti_cheat.py` (cross-platform) provide:

- debugger detection,
- suspicious-process detection,
- optional self-integrity verification using SHA-256, with legacy CRC32 support for C++.

### C++ build

```bat
cl /EHsc /W4 AntiCheat.cpp
```

Set a build-time baseline:

```bat
cl /EHsc /W4 /DJAVELIN_EXPECTED_SHA256="\"<sha256-hex>\"" AntiCheat.cpp
```

Or set `JAVELIN_EXPECTED_SHA256` in the runtime environment. If neither is set, the
integrity check is skipped and the program still performs debugger/process checks.

### Python usage

```bat
python tools/compute_expected_hash.py anti_cheat.py
set JAVELIN_EXPECTED_SHA256=<printed-hash>
python anti_cheat.py
```

Exit codes: 0 clear, 10 integrity mismatch, 11 debugger, 12 suspicious process,
13 invalid configuration.

### Tests and deterministic demo

```bat
python -m unittest discover -s tests -v
python scripts/demo_integrity.py
```

The demo prints exact commands, outputs and exit codes. A maintainer can convert it
to a short screen recording if a video artifact is required.
