"""Regression tests for the optional integrity verification of issue #4.

Run from the repository root:

    python -m unittest discover -s tests -v

Python tests always run (standard library only). C++ tests compile and
execute AntiCheat.cpp with whatever C++ compiler is available; they skip
themselves when no compiler is found (set JAVELIN_CXX to override).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import anticheat  # noqa: E402
import make_hash  # noqa: E402

PY = sys.executable
CPP_SRC = os.path.join(ROOT, "AntiCheat.cpp")
ANTICHEAT_PY = os.path.join(ROOT, "anticheat.py")
MAKE_HASH_PY = os.path.join(ROOT, "make_hash.py")
ENV = anticheat.ENV_EXPECTED_SHA256

KNOWN_SHA_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
KNOWN_SHA_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
KNOWN_CRC_123456789 = 0xCBF43926  # standard CRC32 check value


def run_py(args, env_extra=None):
    env = os.environ.copy()
    env.pop(ENV, None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [PY] + args, capture_output=True, text=True, env=env, cwd=ROOT, timeout=120
    )


def find_cpp_compiler():
    exe = os.environ.get("JAVELIN_CXX")
    if exe:
        return exe, "env"
    for name in ("g++", "clang++", "c++"):
        p = shutil.which(name)
        if p:
            return p, "posix"
    if shutil.which("cl"):
        return "cl", "msvc"
    return None, None


# ---------------------------------------------------------------------------
# Hash primitives
# ---------------------------------------------------------------------------

class TestHashPrimitives(unittest.TestCase):
    def test_sha256_known_vectors(self):
        with tempfile.TemporaryDirectory() as td:
            p_empty = os.path.join(td, "empty.bin")
            with open(p_empty, "wb") as f:
                f.write(b"")
            self.assertEqual(anticheat.sha256_file(p_empty), KNOWN_SHA_EMPTY)

            p_abc = os.path.join(td, "abc.bin")
            with open(p_abc, "wb") as f:
                f.write(b"abc")
            self.assertEqual(anticheat.sha256_file(p_abc), KNOWN_SHA_ABC)

    def test_crc32_matches_zlib(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "check.bin")
            with open(p, "wb") as f:
                f.write(b"123456789")
            self.assertEqual(make_hash.crc32_file(p), KNOWN_CRC_123456789)
            import hashlib
            self.assertEqual(make_hash.sha256_file(p),
                             hashlib.sha256(b"123456789").hexdigest())


# ---------------------------------------------------------------------------
# Python integrity verification
# ---------------------------------------------------------------------------

class TestPythonIntegrity(unittest.TestCase):
    def test_verify_passes_on_match(self):
        sha = anticheat.sha256_file(ANTICHEAT_PY)
        self.assertTrue(anticheat.verify_script_integrity(expected=sha, verbose=False))

    def test_verify_fails_on_mismatch(self):
        self.assertFalse(anticheat.verify_script_integrity(expected="0" * 64, verbose=False))

    def test_verify_fails_on_malformed(self):
        self.assertFalse(anticheat.verify_script_integrity(expected="nothex", verbose=False))

    def test_verify_skips_when_unset(self):
        self.assertTrue(anticheat.verify_script_integrity(expected="", verbose=False))

    def test_print_sha256_cli(self):
        r = run_py([ANTICHEAT_PY, "--print-sha256"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), anticheat.sha256_file(ANTICHEAT_PY))

    def test_cli_match_exit0(self):
        sha = anticheat.sha256_file(ANTICHEAT_PY)
        r = run_py([ANTICHEAT_PY], {ENV: sha})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("All clear", r.stdout)
        self.assertIn("integrity OK", r.stdout)

    def test_cli_mismatch_exit3(self):
        r = run_py([ANTICHEAT_PY], {ENV: "0" * 64})
        self.assertEqual(r.returncode, 3)
        self.assertIn("Integrity check failed", r.stderr)

    def test_cli_unset_exit0_skipped(self):
        r = run_py([ANTICHEAT_PY])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skipped", r.stdout)

    def test_cli_malformed_exit3(self):
        r = run_py([ANTICHEAT_PY], {ENV: "nothex"})
        self.assertEqual(r.returncode, 3)
        self.assertIn("Integrity check failed", r.stderr)


# ---------------------------------------------------------------------------
# make_hash.py
# ---------------------------------------------------------------------------

class TestMakeHash(unittest.TestCase):
    def test_output_and_header(self):
        with tempfile.TemporaryDirectory() as td:
            header = os.path.join(td, "javelin_integrity.h")
            r = run_py([MAKE_HASH_PY, ANTICHEAT_PY, "--header", header])
            self.assertEqual(r.returncode, 0, r.stderr)
            sha = anticheat.sha256_file(ANTICHEAT_PY)
            self.assertIn("sha256: %s" % sha, r.stdout)
            self.assertIn("JAVELIN_EXPECTED_SHA256=%s" % sha, r.stdout)
            self.assertTrue(os.path.isfile(header))
            with open(header) as f:
                text = f.read()
            self.assertIn('#define JAVELIN_EXPECTED_SHA256 "%s"' % sha, text)
            self.assertIn("#define JAVELIN_EXPECTED_CRC32 0x", text)

    def test_missing_file(self):
        r = run_py([MAKE_HASH_PY, os.path.join(ROOT, "no-such-file.xyz")])
        self.assertEqual(r.returncode, 2)


# ---------------------------------------------------------------------------
# C++ integrity verification (compiles AntiCheat.cpp; skips without a compiler)
# ---------------------------------------------------------------------------

class TestCppIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler, cls.kind = find_cpp_compiler()
        if cls.compiler is None:
            raise unittest.SkipTest("no C++ compiler found (set JAVELIN_CXX to enable)")
        cls.tmp = tempfile.mkdtemp(prefix="javelin-cpp-")
        cls.base_exe = cls._build("base", [])
        cls.sha_exe = cls._build("sha-mismatch",
                                 [cls._define('JAVELIN_EXPECTED_SHA256', 'X' * 64)])
        cls.crc_exe = cls._build("crc-mismatch",
                                 [cls._define('JAVELIN_EXPECTED_CRC32', '0x12345678')])

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "tmp"):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _define(cls, name, value):
        # SHA-256 is a string literal (needs quotes); CRC32 is an integer
        # expression (must NOT be quoted).
        quoted = value if name.endswith('SHA256') else value
        if cls.kind in ("posix", "env"):
            if name.endswith('SHA256'):
                return '-D%s="%s"' % (name, quoted)
            return '-D%s=%s' % (name, quoted)
        if name.endswith('SHA256'):
            return '/D"%s=%s"' % (name, quoted)
        return '/D%s=%s' % (name, quoted)

    @classmethod
    def _build(cls, name, extra):
        exe = os.path.join(cls.tmp, "anticheat_%s" % name)
        if cls.kind == "msvc":
            cmd = [cls.compiler, "/std:c++17", "/EHsc", "/O2",
                   "/Fe:%s.exe" % exe, CPP_SRC] + extra
        else:
            cmd = [cls.compiler, "-std=c++17", "-O2", "-Wall", "-Wextra",
                   "-o", exe + ".exe", CPP_SRC] + extra
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=cls.tmp, timeout=600)
        if r.returncode != 0:
            raise AssertionError("C++ build failed: " + r.stdout + " | " + r.stderr)
        out = exe + ".exe"
        return out

    def _run(self, exe, *args):
        return subprocess.run([exe] + list(args), capture_output=True,
                              text=True, timeout=120)

    def test_print_hash_matches_python(self):
        r = self._run(self.base_exe, "--print-hash")
        self.assertEqual(r.returncode, 0, r.stderr)
        m_sha = re.search(r"^sha256:\s*([0-9a-f]{64})\s*$", r.stdout, re.M)
        m_crc = re.search(r"^crc32:\s*0x([0-9A-F]{8})\s*$", r.stdout, re.M)
        self.assertIsNotNone(m_sha, r.stdout)
        self.assertIsNotNone(m_crc, r.stdout)
        # Cross-check the C++ self-hash against an independent Python hash.
        self.assertEqual(m_sha.group(1), anticheat.sha256_file(self.base_exe))
        self.assertEqual(int(m_crc.group(1), 16), make_hash.crc32_file(self.base_exe))

    def test_unconfigured_build_passes(self):
        r = self._run(self.base_exe)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("All clear", r.stdout)

    def test_sha256_mismatch_guarded_exit(self):
        r = self._run(self.sha_exe)
        self.assertEqual(r.returncode, 3)
        self.assertIn("Integrity check failed", r.stderr)
        self.assertIn("SHA-256 mismatch", r.stderr)

    def test_crc32_mismatch_guarded_exit(self):
        r = self._run(self.crc_exe)
        self.assertEqual(r.returncode, 3)
        self.assertIn("Integrity check failed", r.stderr)
        self.assertIn("CRC mismatch", r.stderr)


if __name__ == "__main__":
    unittest.main()
