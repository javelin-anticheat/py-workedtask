# py-workedtask
## Integrity verification

### C++ (`AntiCheat.cpp`)
Build with a baseline CRC32:
```
g++ -DJAVELIN_EXPECTED_CRC32=0x12345678 AntiCheat.cpp -o javelin
```
A non-zero `JAVELIN_EXPECTED_CRC32` enables `checkSelfIntegrity`.

### Python (`javelin_guard.py`)
Set `JAVELIN_EXPECTED_SHA256` to the hex SHA-256 of the protected script:
```
export JAVELIN_EXPECTED_SHA256=$(sha256sum javelin_guard.py | awk '{print $1}')
python3 javelin_guard.py   # -> All clear. Continue.
```
A mismatched hash causes a guarded exit (non-zero) with
`Integrity check failed (SHA-256 mismatch).`
