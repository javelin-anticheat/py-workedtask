import os, subprocess, sys, tempfile
from pathlib import Path
import javelin_guard


def test_no_env_allows():
    os.environ.pop("JAVELIN_EXPECTED_SHA256", None)
    assert javelin_guard.verify_integrity(script_path=Path(javelin_guard.__file__)) is True


def test_matching_hash_allows(tmp_path):
    p = tmp_path / "guard.py"
    p.write_text("print('ok')\n", encoding="utf-8")
    expected = javelin_guard.sha256_file(p)
    assert javelin_guard.verify_integrity(script_path=p, expected=expected) is True


def test_mismatching_hash_blocks(tmp_path):
    p = tmp_path / "guard.py"
    p.write_text("print('ok')\n", encoding="utf-8")
    assert javelin_guard.verify_integrity(script_path=p, expected="0" * 64) is False


def test_cli_exits_guarded_on_mismatch(tmp_path):
    src = Path(javelin_guard.__file__).read_text(encoding="utf-8")
    p = tmp_path / "guard.py"
    p.write_text(src, encoding="utf-8")
    env = os.environ.copy()
    env["JAVELIN_EXPECTED_SHA256"] = "0" * 64
    r = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, env=env)
    assert r.returncode != 0
    assert "Integrity check failed" in r.stderr


def test_cli_allows_on_match(tmp_path):
    src = Path(javelin_guard.__file__).read_text(encoding="utf-8")
    p = tmp_path / "guard.py"
    p.write_text(src, encoding="utf-8")
    env = os.environ.copy()
    env["JAVELIN_EXPECTED_SHA256"] = javelin_guard.sha256_file(p)
    r = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, env=env)
    assert r.returncode == 0
    assert "All clear" in r.stdout
