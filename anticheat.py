import os
import sys
import hashlib

def verify_script_integrity():
    expected_sha256 = os.environ.get('JAVELIN_EXPECTED_SHA256')
    if not expected_sha256:
        print("[Javelin AntiCheat] Warning: JAVELIN_EXPECTED_SHA256 not set. Skipping integrity check.")
        return True
    
    script_path = os.path.abspath(__file__)
    sha256_hash = hashlib.sha256()
    try:
        with open(script_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        current_hash = sha256_hash.hexdigest()
        if current_hash != expected_sha256.lower():
            print("[Javelin AntiCheat] Integrity check failed (SHA-256 mismatch). Exiting.")
            sys.exit(0xCRC)
    except Exception as e:
        print(f"[Javelin AntiCheat] Error reading script for integrity: {e}")
        sys.exit(0xERR)
    
    print("[Javelin AntiCheat] Python script integrity verified successfully.")
    return True

if __name__ == '__main__':
    verify_script_integrity()