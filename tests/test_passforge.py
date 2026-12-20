import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import passforge


class TestGenerate(unittest.TestCase):
    def test_length(self):
        self.assertEqual(len(passforge.generate_password(20)), 20)

    def test_has_all_pools(self):
        pw = passforge.generate_password(32)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))

    def test_no_symbols(self):
        pw = passforge.generate_password(24, use_symbols=False)
        self.assertTrue(pw.isalnum())

    def test_avoid_ambiguous(self):
        pw = passforge.generate_password(64, avoid_ambiguous=True)
        self.assertFalse(set(pw) & set("lI1O0o"))

    def test_too_short(self):
        with self.assertRaises(ValueError):
            passforge.generate_password(3)


class TestPassphrase(unittest.TestCase):
    def test_word_count(self):
        phrase = passforge.generate_passphrase(words=5, add_number=False)
        self.assertEqual(len(phrase.split("-")), 5)


class TestStrength(unittest.TestCase):
    def test_common_is_very_weak(self):
        score, label, _ = passforge.check_strength("password")
        self.assertEqual(score, 0)

    def test_strong_password(self):
        score, label, _ = passforge.check_strength("Xk9#mQ2$vL8!pR4&zW7@")
        self.assertGreaterEqual(score, 3)


if __name__ == "__main__":
    unittest.main()
