#!/usr/bin/env python3
"""tests/test_integrity.py — regression tests for the integrity guards.

Covers both sides of the issue #4 acceptance criteria:

- Python (anti_cheat.py): SHA-256 of the script vs JAVELIN_EXPECTED_SHA256,
  guarded exit on mismatch/malformed, skip when unset, --print-hash helper.
- C++ (AntiCheat.cpp): build in a temp dir, seal, verify, tamper, re-seal,
  and a known-answer check of the embedded SHA-256 against hashlib.

C++ tests are skipped automatically when no C++ compiler is available.

Run:
    python3 tests/test_integrity.py
    # or
    python3 -m unittest discover -s tests -p "test_*.py"
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
ANTI_CHEAT_PY = os.path.join(REPO_ROOT, "anti_cheat.py")
ANTI_CHEAT_CPP = os.path.join(REPO_ROOT, "AntiCheat.cpp")

# Exit codes from AntiCheat.cpp. POSIX masks exit statuses to the low 8 bits.
def _exit(code: int) -> int:
    return code if os.name == "nt" else code & 0xFF

EXIT_INTEGRITY = _exit(0xC1C)


def find_compiler() -> str | None:
    for name in ("clang++", "g++", "c++"):
        path = shutil.which(name)
        if path:
            return path
    return None


def run(cmd: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env={**os.environ, **(env or {})},
    )


class TestPythonGuard(unittest.TestCase):
    """anti_cheat.py: SHA-256 of the script file vs JAVELIN_EXPECTED_SHA256."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.script = os.path.join(self.tmp.name, "guarded.py")
        with open(self.script, "w") as f:
            f.write("#!/usr/bin/env python3\nprint('hello')\n")
        self.expected = hashlib.sha256(
            open(self.script, "rb").read()
        ).hexdigest()

    def test_hash_matches_hashlib(self):
        out = run([sys.executable, ANTI_CHEAT_PY, "--print-hash", "--file", self.script])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), self.expected)

    def test_print_hash_of_self_is_64_hex(self):
        out = run([sys.executable, ANTI_CHEAT_PY, "--print-hash"])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertRegex(out.stdout.strip(), r"^[0-9a-f]{64}$")

    def test_unset_env_skips(self):
        env = {k: v for k, v in os.environ.items() if k != "JAVELIN_EXPECTED_SHA256"}
        out = run([sys.executable, ANTI_CHEAT_PY, "--file", self.script], env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("skipping integrity check", out.stdout)

    def test_matching_hash_passes(self):
        out = run(
            [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
            env={"JAVELIN_EXPECTED_SHA256": self.expected},
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("integrity OK", out.stdout)

    def test_uppercase_expected_hash_passes(self):
        out = run(
            [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
            env={"JAVELIN_EXPECTED_SHA256": self.expected.upper()},
        )
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_mismatch_exits_3(self):
        out = run(
            [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
            env={"JAVELIN_EXPECTED_SHA256": "ab" * 32},
        )
        self.assertEqual(out.returncode, 3)
        self.assertIn("integrity check failed", out.stderr)
        self.assertIn(self.expected, out.stderr)

    def test_tampered_file_exits_3(self):
        with open(self.script, "a") as f:
            f.write("print('tampered')\n")
        out = run(
            [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
            env={"JAVELIN_EXPECTED_SHA256": self.expected},
        )
        self.assertEqual(out.returncode, 3)
        self.assertIn("integrity check failed", out.stderr)

    def test_malformed_expected_exits_3(self):
        for bad in ("garbage", self.expected[:63], self.expected + "0"):
            with self.subTest(bad=bad[:20]):
                out = run(
                    [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
                    env={"JAVELIN_EXPECTED_SHA256": bad},
                )
                self.assertEqual(out.returncode, 3, out.stderr)

    def test_empty_env_treated_as_unset(self):
        for blank in ("", "  "):
            with self.subTest(blank=blank):
                out = run(
                    [sys.executable, ANTI_CHEAT_PY, "--file", self.script],
                    env={"JAVELIN_EXPECTED_SHA256": blank},
                )
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn("skipping integrity check", out.stdout)


@unittest.skipIf(find_compiler() is None, "no C++ compiler available")
class TestCppGuard(unittest.TestCase):
    """AntiCheat.cpp: seal / verify / tamper / re-seal of the executable."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.binary = os.path.join(cls.tmp.name, "javelin-anticheat")
        build = run(
            [find_compiler(), "-std=c++17", "-o", cls.binary, ANTI_CHEAT_CPP]
        )
        assert build.returncode == 0, f"build failed:\n{build.stderr}"

        # Known-answer check: on an unsealed binary --print-hash reports the
        # SHA-256 of the whole file; it must match hashlib.
        out = run([cls.binary, "--print-hash"])
        cls.unsealed_sha256 = dict(
            line.split(":", 1) for line in out.stdout.splitlines() if ":" in line
        )["sha256"].strip()
        with open(cls.binary, "rb") as f:
            cls.hashlib_sha256 = hashlib.sha256(f.read()).hexdigest()

        # Seal it.
        seal = run([cls.binary, "--seal"])
        assert seal.returncode == 0, seal.stderr
        cls.seal_output = seal.stdout

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _restore(self):
        """Rebuild a pristine, sealed binary (tests mutate the file)."""
        os.remove(self.binary)
        run([find_compiler(), "-std=c++17", "-o", self.binary, ANTI_CHEAT_CPP])
        run([self.binary, "--seal"])

    def test_sha256_known_answer(self):
        self.assertEqual(self.unsealed_sha256, self.hashlib_sha256)

    def test_seal_reports_hash_and_file_is_sealed(self):
        self.assertIn("sealed", self.seal_output)
        out = run([self.binary, "--print-hash"])
        fields = dict(
            line.split(":", 1) for line in out.stdout.splitlines() if ":" in line
        )
        self.assertEqual(fields["sealed"].strip(), "yes")

    def test_sealed_run_passes(self):
        self._restore()
        out = run([self.binary])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Integrity OK", out.stdout)

    def test_unsealed_run_skips(self):
        os.remove(self.binary)
        run([find_compiler(), "-std=c++17", "-o", self.binary, ANTI_CHEAT_CPP])
        out = run([self.binary])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("integrity check disabled", out.stdout)

    def test_tampered_binary_exits_with_integrity_code(self):
        self._restore()
        with open(self.binary, "ab") as f:
            f.write(b"\x90")  # append a byte -> changes the seal-view hash
        out = run([self.binary])
        self.assertEqual(out.returncode, EXIT_INTEGRITY, out.stderr)
        self.assertIn("SHA-256 mismatch", out.stderr)

    def test_corrupted_seal_field_exits_with_integrity_code(self):
        # Flip a byte inside the seal trailer (the expected-hash field).
        # NB: flipping a byte in the middle of the image would also work, but
        # on macOS it can trip code-signing and get SIGKILLed before the
        # guard runs; the trailer is guard data, not signed code.
        self._restore()
        with open(self.binary, "rb") as f:
            image = f.read()
        tag_pos = image.rfind(b"[JAVELIN-INTEG]")
        self.assertGreater(tag_pos, 0)
        field_pos = tag_pos + len(b"[JAVELIN-INTEG]")
        with open(self.binary, "r+b") as f:
            f.seek(field_pos)
            b = f.read(1)
            f.seek(field_pos)
            f.write(bytes([b[0] ^ 0x01]))
        out = run([self.binary])
        self.assertEqual(out.returncode, EXIT_INTEGRITY, out.stderr)
        self.assertIn("SHA-256 mismatch", out.stderr)

    def test_reseal_after_tamper_recovers(self):
        self._restore()
        with open(self.binary, "ab") as f:
            f.write(b"tamper")
        self.assertEqual(run([self.binary]).returncode, EXIT_INTEGRITY)
        self.assertEqual(run([self.binary, "--seal"]).returncode, 0)
        out = run([self.binary])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Integrity OK", out.stdout)

    def test_seal_is_idempotent(self):
        self._restore()
        first = run([self.binary, "--seal"]).stdout
        second = run([self.binary, "--seal"]).stdout
        self.assertEqual(first, second)
        self.assertEqual(run([self.binary]).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)