# py-workedtask

## Integrity Verification

### C++ (Executable)
- Compile with `-DJAVELIN_EXPECTED_CRC32=0xYOUR_CRC32`.
- If integrity check fails, the process exits with code `0x54A`.

### Python (Scripts)
- Use `integrity.py` to verify script integrity.
- Set environment variable `JAVELIN_EXPECTED_SHA256` to the expected hash.
- Call `check_integrity_env()` at the start of your entry point.