import hashlib
import os

def verify_file_sha256(file_path, expected_hash):
    """Verifies the SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest() == expected_hash
    except FileNotFoundError:
        return False

def check_integrity_env():
    """Checks environment variable for expected hash."""
    expected = os.environ.get("JAVELIN_EXPECTED_SHA256")
    if not expected:
        return True
    return verify_file_sha256(__file__, expected)