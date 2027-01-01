"""Unit tests for Javelin integrity verification (Python + C++ binary seal)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import anticheat  # noqa: E402


class IntegrityVerificationTests(unittest.TestCase):
    def test_optional_when_env_var_unset(self) -> None:
        old = os.environ.pop(anticheat.ENV_EXPECTED_SHA256, None)
        try:
            ok, msg = anticheat.verify_script_integrity()
            self.assertTrue(ok)
            self.assertIn("skipped", msg)
        finally:
            if old is not None:
                os.environ[anticheat.ENV_EXPECTED_SHA256] = old

    def test_matching_sha256_passes_case_insensitively(self) -> None:
        expected = anticheat.compute_file_sha256().upper()
        ok, msg = anticheat.verify_script_integrity(expected_sha256=f"  {expected}\n")
        self.assertTrue(ok)
        self.assertIn("verified", msg)

    def test_mismatched_sha256_fails_closed(self) -> None:
        wrong = "0" * 64
        ok, msg = anticheat.verify_script_integrity(expected_sha256=wrong)
        self.assertFalse(ok)
        self.assertIn("SHA-256 mismatch", msg)

    def test_malformed_sha256_fails_closed(self) -> None:
        ok, msg = anticheat.verify_script_integrity(expected_sha256="not-a-valid-sha256")
        self.assertFalse(ok)
        self.assertIn("invalid", msg)

    def test_tampered_script_triggers_guarded_exit_subprocess(self) -> None:
        script_file = ROOT_DIR / "anticheat.py"
        real_hash = anticheat.compute_file_sha256(script_file)

        env_ok = dict(os.environ)
        env_ok[anticheat.ENV_EXPECTED_SHA256] = real_hash
        cp_ok = subprocess.run(
            [sys.executable, str(script_file), "--integrity-only"],
            env=env_ok,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(cp_ok.returncode, 0, cp_ok.stderr)
        self.assertIn("All clear", cp_ok.stdout)

        env_bad = dict(os.environ)
        env_bad[anticheat.ENV_EXPECTED_SHA256] = ("f" if real_hash[0] != "f" else "e") + real_hash[1:]
        cp_bad = subprocess.run(
            [sys.executable, str(script_file), "--integrity-only"],
            env=env_bad,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(cp_bad.returncode, anticheat.EXIT_INTEGRITY_FAILED)
        self.assertIn("Integrity check failed", cp_bad.stderr)

    def test_cpp_binary_seal_is_invariant_after_stamping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_exe = Path(td) / "AntiCheat.exe"
            payload = (
                b"MZ\x90\x00_FAKE_PE_CODE_SECTION_"
                + b"JAVELIN_SHA256:"
                + (b"0" * 64)
                + b"_TRAILING_RDATA_"
            )
            fake_exe.write_bytes(payload)
            pre_hash = anticheat.compute_cpp_invariant_sha256(fake_exe)
            stamped = anticheat.stamp_cpp_executable(fake_exe)
            post_hash = anticheat.compute_cpp_invariant_sha256(fake_exe)
            self.assertEqual(pre_hash, stamped)
            self.assertEqual(stamped, post_hash)
            self.assertIn(b"JAVELIN_SHA256:" + stamped.encode("ascii"), fake_exe.read_bytes())


if __name__ == "__main__":
    unittest.main()
