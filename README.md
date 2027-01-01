# py-workedtask — Javelin Minimal Anti-Cheat Guards

Minimal runtime anti-cheat and self-integrity guards in **C++ (Windows)** and **Python**.

## Features

- **Debugger detection**: `IsDebuggerPresent` + PEB `BeingDebugged` (`AntiCheat.cpp`), `sys.gettrace` + `sys.monitoring` (`anticheat.py`).
- **Suspicious process scan**: scans active processes for common memory-tampering / reverse-engineering tools.
- **Optional self-integrity verification**:
  - **C++ (`AntiCheat.cpp`)**: supports **SHA-256** (`JAVELIN_EXPECTED_SHA256` or post-build binary seal) and **CRC32** (`JAVELIN_EXPECTED_CRC32`) of the running executable (`GetModuleFileNameW`).
  - **Python (`anticheat.py`)**: computes the **SHA-256** of the running script file and compares it in constant time (`hmac.compare_digest`) against `JAVELIN_EXPECTED_SHA256`.
  - **Guarded exit**: any hash mismatch or malformed digest terminates immediately with guarded non-zero exit code `0x49` (`73`).

---

## 1. Python Setup (`JAVELIN_EXPECTED_SHA256`)

If `JAVELIN_EXPECTED_SHA256` is unset or empty, the integrity check is skipped. To enforce script integrity:

### PowerShell (Windows)

```powershell
# 1) Compute the expected SHA-256 of anticheat.py
$env:JAVELIN_EXPECTED_SHA256 = (python anticheat.py --print-sha256).Trim()

# 2) Run with integrity enforcement active (exits 0 when intact, 73 on mismatch)
python anticheat.py
```

### Bash (Linux / macOS)

```bash
export JAVELIN_EXPECTED_SHA256="$(python3 anticheat.py --print-sha256)"
python3 anticheat.py
```

---

## 2. C++ Setup (`AntiCheat.cpp`)

Because hashing an entire executable changes whenever a new hash string is compiled into it, `AntiCheat.cpp` normalizes the 64-byte digest slot (`JAVELIN_SHA256:...` / `JAVELIN_EXPECTED_SHA256`) during SHA-256 calculation so the expected digest stays invariant across stamping or two-pass builds.

### Option A: Build + Post-Build Seal Stamp (Recommended, 1 Compile)

```powershell
# 1) Compile once (MSVC or MinGW-w64)
cl /std:c++17 /EHsc /O2 AntiCheat.cpp /Fe:AntiCheat.exe
# (or: g++ -std=c++17 -O2 AntiCheat.cpp -o AntiCheat.exe)

# 2) Stamp the invariant SHA-256 seal into the compiled executable
python anticheat.py --stamp-exe AntiCheat.exe

# 3) Run — any byte modification to AntiCheat.exe now triggers guarded exit (73)
.\AntiCheat.exe
```

### Option B: Two-Pass Build-Time Constant (`JAVELIN_EXPECTED_SHA256`)

```powershell
# Pass 1: build baseline binary and query its slot-invariant SHA-256
cl /std:c++17 /EHsc /O2 AntiCheat.cpp /Fe:AntiCheat.exe
$HASH = (python anticheat.py --compute-cpp-hash AntiCheat.exe).Trim()

# Pass 2: rebuild with build-time constant embedded
cl /std:c++17 /EHsc /O2 /DJAVELIN_EXPECTED_SHA256="\"$HASH\"" AntiCheat.cpp /Fe:AntiCheat.exe
.\AntiCheat.exe
```

### Option C: Build-Time CRC32 Constant (`JAVELIN_EXPECTED_CRC32`)

```powershell
cl /std:c++17 /EHsc /O2 AntiCheat.cpp /Fe:AntiCheat.exe
.\AntiCheat.exe --print-self-hash
cl /std:c++17 /EHsc /O2 /DJAVELIN_EXPECTED_CRC32=0x12345678u AntiCheat.cpp /Fe:AntiCheat.exe
```

---

## 3. Running Unit Tests

```powershell
python -m unittest discover -s tests -v
```
