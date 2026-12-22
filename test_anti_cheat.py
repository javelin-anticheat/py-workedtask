import hashlib
import os
import pathlib
import tempfile
import unittest

import anti_cheat


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.previous = os.environ.get("JAVELIN_EXPECTED_SHA256")
        self.temp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.temp.name) / "entry.py"
        self.path.write_bytes(b"print('trusted')\n")

    def tearDown(self):
        if self.previous is None:
            os.environ.pop("JAVELIN_EXPECTED_SHA256", None)
        else:
            os.environ["JAVELIN_EXPECTED_SHA256"] = self.previous
        self.temp.cleanup()

    def test_disabled_when_unset(self):
        os.environ.pop("JAVELIN_EXPECTED_SHA256", None)
        self.assertTrue(anti_cheat.verify_self_integrity(self.path))

    def test_matching_digest_passes(self):
        os.environ["JAVELIN_EXPECTED_SHA256"] = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertTrue(anti_cheat.verify_self_integrity(self.path))

    def test_modified_script_is_rejected(self):
        os.environ["JAVELIN_EXPECTED_SHA256"] = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.path.write_bytes(b"print('tampered')\n")
        self.assertFalse(anti_cheat.verify_self_integrity(self.path))

    def test_malformed_digest_is_rejected(self):
        os.environ["JAVELIN_EXPECTED_SHA256"] = "not-a-sha256"
        self.assertFalse(anti_cheat.verify_self_integrity(self.path))


if __name__ == "__main__":
    unittest.main()
