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

    def test_exclude_never_appears(self):
        for _ in range(50):
            pw = passforge.generate_password(24, exclude="@#$abcXYZ09")
            self.assertFalse(set(pw) & set("@#$abcXYZ09"))
            self.assertTrue(any(c.isdigit() for c in pw))

    def test_exclude_emptying_pool_raises(self):
        with self.assertRaises(ValueError):
            passforge.generate_password(16, exclude="0123456789")

    def test_no_repeat_all_different_with_coverage(self):
        pw = passforge.generate_password(20, no_repeat=True)
        self.assertEqual(len(set(pw)), 20)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))

    def test_no_repeat_too_long_raises(self):
        with self.assertRaises(ValueError):
            passforge.generate_password(200, no_repeat=True)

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


class TestPin(unittest.TestCase):
    def test_pin_length_and_digits(self):
        pin = passforge.generate_pin(6)
        self.assertEqual(len(pin), 6)
        self.assertTrue(pin.isdigit())

    def test_pin_never_trivial(self):
        for _ in range(200):
            pin = passforge.generate_pin(6)
            self.assertGreater(len(set(pin)), 1)
            self.assertNotEqual(pin[:3], pin[3:])

    def test_pin_too_short(self):
        with self.assertRaises(ValueError):
            passforge.generate_pin(3)


class TestPatternsAndCrackTime(unittest.TestCase):
    def test_keyboard_walk_flagged(self):
        self.assertTrue(passforge.find_patterns("Qwerty123!x"))

    def test_run_flagged(self):
        self.assertTrue(passforge.find_patterns("abcdEFGH9!"))

    def test_random_not_flagged(self):
        self.assertEqual(passforge.find_patterns("Xk9#mQ2$vL8!pR4&"), [])

    def test_crack_time_weak_vs_strong(self):
        self.assertEqual(passforge.crack_time_estimate("abc"), "under a second")
        self.assertIn("year", passforge.crack_time_estimate("Xk9#mQ2$vL8!pR4&zW7@"))

    def test_pattern_lowers_score(self):
        score, _, tips = passforge.check_strength("Qwerty123456!")
        self.assertLessEqual(score, 2)
        self.assertTrue(any("keyboard" in t for t in tips))


class TestWordlist(unittest.TestCase):
    def test_custom_wordlist(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# comment\n" + "\n".join(
                ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]))
            path = fh.name
        words = passforge.load_wordlist(path)
        self.assertEqual(len(words), 8)
        phrase = passforge.generate_passphrase(words=3, add_number=False, wordlist=words)
        for part in phrase.split("-"):
            self.assertIn(part.lower(), words)


class TestAuditAndLeet(unittest.TestCase):
    def test_leet_common_is_very_weak(self):
        score, _, tips = passforge.check_strength("P@ssw0rd!")
        self.assertEqual(score, 0)
        self.assertTrue(any("leet" in t for t in tips))

    def test_year_flagged(self):
        self.assertTrue(any("year" in w for w in passforge.find_patterns("Falcon2024!x")))

    def test_audit_counts_without_echoing(self):
        report = passforge.audit_passwords(
            ["password", "P@ssw0rd!", "Xk9#mQ2$vL8!pR4&zW7@", "Xk9#mQ2$vL8!pR4&zW7@"])
        self.assertEqual(report["total"], 4)
        self.assertEqual(report["common_passwords"], 2)
        self.assertEqual(report["reused_entries"], 2)
        self.assertEqual(report["unique_passwords"], 3)
        self.assertNotIn("Xk9#mQ2$vL8!pR4&zW7@", str(report))

    def test_audit_strong_batch_grades_well(self):
        report = passforge.audit_passwords(
            ["Xk9#mQ2$vL8!pR4&zW7@", "Tr7!wQ9#zX2$mK5&vN8@"])
        self.assertIn(report["grade"], ("A", "B"))
        self.assertEqual(report["weak_or_worse"], 0)

    def test_audit_empty_raises(self):
        with self.assertRaises(ValueError):
            passforge.audit_passwords(["", ""])


class TestBreach(unittest.TestCase):
    def test_only_prefix_leaves_machine(self):
        seen = {}
        import hashlib
        digest = hashlib.sha1(b"hunter2-example").hexdigest().upper()
        def fake_fetch(url):
            seen["url"] = url
            return f"{digest[5:]}:42\n{'A'*35}:1\n"
        self.assertEqual(passforge.breach_count("hunter2-example", fetch=fake_fetch), 42)
        self.assertTrue(seen["url"].endswith("/range/" + digest[:5]))
        self.assertNotIn(digest[5:], seen["url"])
        self.assertNotIn("hunter2", seen["url"])

    def test_not_found_is_zero(self):
        self.assertEqual(passforge.breach_count("x", fetch=lambda url: "B"*35 + ":7\n"), 0)
