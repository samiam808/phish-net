import unittest

from email import policy
from email.parser import BytesParser

from email_checker import check_link, check_sender


class ReportChecksTests(unittest.TestCase):
    def test_display_name_email_mismatch_is_flagged(self):
        raw = (
            b'From: "support@trusted.example" <person@other.example>\r\n'
            b"To: student@example.test\r\n"
            b"Subject: Test\r\n"
            b"\r\n"
            b"Hello\r\n"
        )

        message = BytesParser(policy=policy.default).parsebytes(raw)
        result = check_sender(message)

        codes = {finding["code"] for finding in result["findings"]}

        self.assertIn("display_name_domain_mismatch", codes)

    def test_received_headers_are_collected(self):
        raw = (
            b"Received: from relay.example by destination.example\r\n"
            b"From: sender@example.test\r\n"
            b"To: student@example.test\r\n"
            b"\r\n"
            b"Hello\r\n"
        )

        message = BytesParser(policy=policy.default).parsebytes(raw)
        result = check_sender(message)

        self.assertEqual(len(result["received_headers"]), 1)
        self.assertIn("relay.example", result["received_headers"][0])

    def test_external_redirect_parameter_is_flagged(self):
        result = check_link(
            "https://example.test/login"
            "?redirect=https%3A%2F%2Fother.example%2Fpage"
        )

        codes = {finding["code"] for finding in result["findings"]}

        self.assertIn("external_redirect_parameter", codes)

    def test_same_domain_redirect_is_not_flagged(self):
        result = check_link(
            "https://example.test/login"
            "?redirect=https%3A%2F%2Fexample.test%2Faccount"
        )

        codes = {finding["code"] for finding in result["findings"]}

        self.assertNotIn("external_redirect_parameter", codes)


if __name__ == "__main__":
    unittest.main()