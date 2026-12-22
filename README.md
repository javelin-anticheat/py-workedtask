# Javelin self-integrity guard

This change adds an optional SHA-256 integrity check for both the Windows C++
sample and the Python entry-point helper. A digest mismatch exits with code 3
before normal work begins.

## Python

Set `JAVELIN_EXPECTED_SHA256` to the SHA-256 of the deployed `anti_cheat.py`.
Leave it empty in development. Run tests with:

```powershell
python -m unittest -v test_anti_cheat.py
```

## C++

Compile `AntiCheat.cpp` with BCrypt and define
`JAVELIN_EXPECTED_SHA256` to the 64-character lowercase digest of the release
executable. For MSVC, BCrypt is linked by the source's `#pragma comment`:

```powershell
cl /EHsc /DJAVELIN_EXPECTED_SHA256=\"<64-hex-digest>\" AntiCheat.cpp
```

The value must be produced after the final executable is built and then
embedded by the release pipeline; development builds may omit it.
