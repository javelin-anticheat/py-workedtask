import hashlib
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import anti_cheat as ac


class IntegrityTests(unittest.TestCase):
    def test_sha256_file(self):
        p = Path(__file__).with_name("sample.bin")
        p.write_bytes(b"javelin\x00test")
        self.assertEqual(
            ac.sha256_file(p),
            hashlib.sha256(b"javelin\x00test").hexdigest(),
        )

    def test_expected_hash_validation(self):
        self.assertIsNone(ac.expected_hash({}))
        self.assertEqual(ac.expected_hash({ac.EXPECTED_ENV: "A" * 64}), "a" * 64)
        with self.assertRaises(ValueError):
            ac.expected_hash({ac.EXPECTED_ENV: "abc"})

    def test_integrity_pass_and_fail(self):
        p = Path(__file__).with_name("target.txt")
        p.write_text("good", encoding="utf-8")
        good = hashlib.sha256(b"good").hexdigest()
        ok, msg = ac.check_integrity(p, good)
        self.assertTrue(ok)
        self.assertIn("OK", msg)
        ok, msg = ac.check_integrity(p, "0" * 64)
        self.assertFalse(ok)
        self.assertIn("mismatch", msg)

    def test_integrity_skipped(self):
        ok, msg = ac.check_integrity(Path(__file__), None)
        self.assertTrue(ok)
        self.assertIn("skipped", msg)

    def test_process_detection_injected(self):
        self.assertTrue(ac.suspicious_process_present(["cheatengine.exe"]))
        self.assertTrue(ac.suspicious_process_present(["X64DBG.EXE"]))
        self.assertFalse(ac.suspicious_process_present(["python.exe"]))

    def test_cli_exit_codes(self):
        script = Path(__file__).resolve().parents[1] / "anti_cheat.py"
        env = os.environ.copy()
        env.pop(ac.EXPECTED_ENV, None)
        r = subprocess.run(
            [sys.executable, str(script)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertIn(r.returncode, (ac.EXIT_OK, ac.EXIT_DEBUGGER, ac.EXIT_PROCESS))
        env[ac.EXPECTED_ENV] = "0" * 64
        r = subprocess.run(
            [sys.executable, str(script)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, ac.EXIT_INTEGRITY)


if __name__ == "__main__":
    unittest.main()
