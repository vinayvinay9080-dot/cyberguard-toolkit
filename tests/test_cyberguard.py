import string
import unittest

from cyberguard import check_password_strength, check_url, generate_password, hash_text


class PasswordToolTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        report = check_password_strength("password123")
        self.assertLessEqual(report.score, 10)
        self.assertEqual(report.rating, "Very Weak")

    def test_strong_password_scores_high(self):
        report = check_password_strength("Tr7!mango#River92$Sky")
        self.assertGreaterEqual(report.score, 85)

    def test_generated_password_length_and_groups(self):
        password = generate_password(18)
        self.assertEqual(len(password), 18)
        self.assertTrue(any(char.islower() for char in password))
        self.assertTrue(any(char.isupper() for char in password))
        self.assertTrue(any(char.isdigit() for char in password))
        self.assertTrue(any(char in string.punctuation for char in password))

    def test_short_generated_password_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_password(6)


class UrlToolTests(unittest.TestCase):
    def test_normal_url_is_low_risk(self):
        report = check_url("https://github.com")
        self.assertLess(report.risk_score, 15)

    def test_phishing_style_url_is_high_risk(self):
        report = check_url(
            "http://google-secure-login-verify.example.xyz/account/update")
        self.assertGreaterEqual(report.risk_score, 60)

    def test_ip_url_is_flagged(self):
        report = check_url("http://192.168.1.10/login")
        self.assertGreaterEqual(report.risk_score, 35)


class HashToolTests(unittest.TestCase):
    def test_sha256_known_value(self):
        self.assertEqual(
            hash_text("hello", "sha256"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_unknown_algorithm_is_rejected(self):
        with self.assertRaises(ValueError):
            hash_text("hello", "unknown")


if __name__ == "__main__":
    unittest.main()
