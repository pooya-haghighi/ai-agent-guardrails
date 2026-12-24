import unittest

from ai_agent_guardrails.pii import redact_pii


class RedactPiiTests(unittest.TestCase):
    def test_email_redacted(self):
        result = redact_pii("Contact sara.example@mail.com please")
        self.assertNotIn("sara.example@mail.com", result.text)
        self.assertIn("[REDACTED:email]", result.text)
        self.assertEqual(result.findings, [("email", 1)])

    def test_luhn_valid_card_redacted(self):
        result = redact_pii("card 4242 4242 4242 4242 on file")
        self.assertNotIn("4242", result.text)
        self.assertIn(("credit_card", 1), result.findings)

    def test_luhn_invalid_digits_left_alone(self):
        result = redact_pii("order 1234 5678 9012 3456 shipped")
        self.assertIn("1234 5678 9012 3456", result.text)
        self.assertNotIn("credit_card", [k for k, _ in result.findings])

    def test_international_phone_redacted(self):
        result = redact_pii("call +49 30 901820123 today")
        self.assertNotIn("901820123", result.text)
        self.assertIn("phone", [k for k, _ in result.findings])

    def test_api_key_shapes_redacted(self):
        fake_sk = "sk-" + "a" * 24
        fake_ghp = "ghp_" + "B" * 36
        text = f"keys: {fake_sk} and {fake_ghp}"
        result = redact_pii(text)
        self.assertNotIn(fake_sk, result.text)
        self.assertNotIn(fake_ghp, result.text)
        self.assertIn(("api_key", 2), result.findings)

    def test_aws_access_key_redacted(self):
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        result = redact_pii(f"aws {fake_aws} here")
        self.assertNotIn(fake_aws, result.text)

    def test_jwt_redacted(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
        result = redact_pii(f"token {jwt} end")
        self.assertNotIn(jwt, result.text)
        self.assertIn(("jwt", 1), result.findings)

    def test_clean_text_unchanged(self):
        text = "The meeting moved to Tuesday at noon."
        result = redact_pii(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.findings, [])

    def test_findings_never_echo_values(self):
        result = redact_pii("mail a@b.co and a@b.co again")
        self.assertEqual(result.findings, [("email", 2)])
        self.assertNotIn("a@b.co", str(result.findings))

    def test_non_string_rejected(self):
        with self.assertRaises(TypeError):
            redact_pii(123)


if __name__ == "__main__":
    unittest.main()
