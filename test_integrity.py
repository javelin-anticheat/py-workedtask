import unittest
import os
from integrity import verify_file_sha256

class TestIntegrity(unittest.TestCase):
    def setUp(self):
        self.test_file = "temp_test.txt"
        with open(self.test_file, "w") as f:
            f.write("hello world")
        self.valid_hash = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    def tearDown(self):
        if os.path.exists(self.test_file):
            os.remove(self.test_file)

    def test_valid_hash(self):
        self.assertTrue(verify_file_sha256(self.test_file, self.valid_hash))

    def test_invalid_hash(self):
        self.assertFalse(verify_file_sha256(self.test_file, "wronghash"))

    def test_missing_file(self):
        self.assertFalse(verify_file_sha256("nonexistent.txt", self.valid_hash))

    def test_empty_hash(self):
        self.assertFalse(verify_file_sha256(self.test_file, ""))

    def test_hash_type(self):
        self.assertIsInstance(verify_file_sha256(self.test_file, self.valid_hash), bool)

if __name__ == "__main__":
    unittest.main()