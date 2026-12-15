import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "anti_cheat.py"


def run(
    *args: str,
    env: dict | None = None,
    replace_env: bool = False,
) -> subprocess.CompletedProcess[str]:
    if env is None:
        merged = os.environ.copy()
    elif replace_env:
        merged = env
    else:
        merged = os.environ.copy()
        merged.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        env=merged,
        capture_output=True,
        text=True,
        check=False,
    )


def test_print_hash_matches_computed_digest():
    expected = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
    result = run("--print-hash")
    assert result.returncode == 0
    assert result.stdout.strip() == expected


def test_missing_expected_env_exits_zero():
    env = {k: v for k, v in os.environ.items() if k != "JAVELIN_EXPECTED_SHA256"}
    result = run(env=env, replace_env=True)
    assert result.returncode == 0


def test_matching_expected_sha256_exits_zero():
    digest = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
    result = run(env={"JAVELIN_EXPECTED_SHA256": digest})
    assert result.returncode == 0


def test_mismatch_expected_sha256_exits_three():
    result = run(env={"JAVELIN_EXPECTED_SHA256": "0" * 64})
    assert result.returncode == 3
    assert "Integrity check failed" in result.stderr


def test_invalid_expected_sha256_exits_three():
    result = run(env={"JAVELIN_EXPECTED_SHA256": "not-a-hash"})
    assert result.returncode == 3
    assert "Invalid JAVELIN_EXPECTED_SHA256" in result.stderr
