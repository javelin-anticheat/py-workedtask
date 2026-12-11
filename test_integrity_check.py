"""Tests for javelin_integrity_check.

Run with:  python3 -m pytest tests/ -q
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import javelin_integrity_check as jic


def _write(tmp_path, data: bytes, name="target.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_sha256_file_matches_hashlib(tmp_path):
    data = b"javelin" * 100_000  # > one chunk, exercises chunked reading
    path = _write(tmp_path, data)
    assert jic.sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_skipped_when_env_unset(tmp_path, monkeypatch):
    monkeypatch.delenv(jic.ENV_VAR, raising=False)
    path = _write(tmp_path, b"anything")
    assert jic.verify_integrity(path) == jic.EXIT_OK


def test_pass_when_hash_matches(tmp_path, monkeypatch):
    data = b"print('hello')"
    path = _write(tmp_path, data)
    monkeypatch.setenv(jic.ENV_VAR, hashlib.sha256(data).hexdigest())
    assert jic.verify_integrity(path) == jic.EXIT_OK


def test_uppercase_expected_hash_accepted(tmp_path, monkeypatch):
    data = b"abc"
    path = _write(tmp_path, data)
    monkeypatch.setenv(jic.ENV_VAR, hashlib.sha256(data).hexdigest().upper())
    assert jic.verify_integrity(path) == jic.EXIT_OK


def test_mismatch_returns_3(tmp_path, monkeypatch):
    path = _write(tmp_path, b"tampered")
    monkeypatch.setenv(jic.ENV_VAR, "0" * 64)
    assert jic.verify_integrity(path) == jic.EXIT_MISMATCH == 3


def test_bad_expected_value_returns_5(tmp_path, monkeypatch):
    path = _write(tmp_path, b"x")
    monkeypatch.setenv(jic.ENV_VAR, "not-a-hash")
    assert jic.verify_integrity(path) == jic.EXIT_BAD_CONFIG == 5


def test_missing_file_returns_4(tmp_path, monkeypatch):
    monkeypatch.setenv(jic.ENV_VAR, "a" * 64)
    assert jic.verify_integrity(str(tmp_path / "nope.bin")) == jic.EXIT_IO_ERROR == 4


def test_main_exit_codes(tmp_path, monkeypatch):
    data = b"payload"
    path = _write(tmp_path, data)
    monkeypatch.setenv(jic.ENV_VAR, hashlib.sha256(data).hexdigest())
    assert jic.main([path]) == 0
    monkeypatch.setenv(jic.ENV_VAR, "f" * 64)
    assert jic.main([path]) == 3
