"""Optional integrity check for the running Python script."""
import hashlib
import hmac
import os
from pathlib import Path
import re
import sys


def verify_script(path, expected):
    if expected is None:
        return True
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        return False
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as source:
            for chunk in iter(lambda: source.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return False
    return hmac.compare_digest(digest.hexdigest(), expected.lower())


if __name__ == "__main__":
    if not verify_script(__file__, os.environ.get("JAVELIN_EXPECTED_SHA256")):
        sys.exit("Script integrity check failed.")
    print("Integrity check passed or disabled.")
