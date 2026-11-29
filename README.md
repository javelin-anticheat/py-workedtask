# py-workedtask## Optional integrity checks

For Python, record the SHA-256 of a trusted release and configure it before launch:

    $env:JAVELIN_EXPECTED_SHA256 = (Get-FileHash .\AntiCheat.py -Algorithm SHA256).Hash
    python .\AntiCheat.py

Keep that value separately and reuse it for later launches. An unset variable disables verification.

For a Windows MSVC release, build from a Developer Command Prompt:

    cl /EHsc /DJAVELIN_EXPECTED_CRC32=0x2144DF1Cu AntiCheat.cpp
    python -c "import pathlib,struct,zlib; p=pathlib.Path('AntiCheat.exe'); crc=zlib.crc32(p.read_bytes()); p.open('ab').write(struct.pack('<I',crc))"

Appending the little-endian CRC makes the final file CRC32 equal to the compiled constant. Perform this step only during trusted packaging. The default build disables the check. A mismatch exits with status 3. CRC32 detects file corruption but offers no cryptographic authenticity.
