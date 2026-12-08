import unittest
from anti_cheat import checkDebugger, checkSuspiciousProcesses, JAVELIN_EXPECTED_CRC32, main

class TestAntiCheat(unittest.TestCase):
    def test_debugger_detection(self):
        self.assertTrue(checkDebugger())

    def test_suspicious_process_detection(self):
        self.assertTrue(checkSuspiciousProcesses())

    def test_self_integrity(self):
        self.assertEqual(main(), 0)

if __name__ == '__main__':
    unittest.main()