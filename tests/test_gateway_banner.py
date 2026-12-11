import unittest

from email.message import EmailMessage

from gateway_scanner import add_warning_banner


class GatewayBannerTests(unittest.TestCase):
    def test_multipart_message_keeps_attachment_and_gets_banners(self):
        message = EmailMessage()
        message["From"] = "alex@phishnet.test"
        message["To"] = "student@mailpit.test"
        message["Subject"] = "Attachment test"

        # create the plain-text and HTML versions
        message.set_content("Hello Sam. Please see the attachment.")
        message.add_alternative(
            "<html><body><h2>Hello Sam</h2>"
            "<p>Please see the <strong>attachment</strong>.</p>"
            "</body></html>",
            subtype="html",
        )

        # add a small attachment
        message.add_attachment(
            b"This is a test attachment.",
            maintype="text",
            subtype="plain",
            filename="test.txt",
        )

        added = add_warning_banner(message, "Phishing")

        plain_body = message.get_body(
            preferencelist=("plain",)
        ).get_content()

        html_body = message.get_body(
            preferencelist=("html",)
        ).get_content()

        attachments = list(message.iter_attachments())

        self.assertTrue(added)

        # both message views should include the warning
        self.assertIn("PHISHNET: Possible phishing", plain_body)
        self.assertIn("PhishNet: Possible phishing", html_body)

        # the original HTML formatting should remain
        # the original HTML formatting should remain
        self.assertIn("<strong>attachment</strong>", html_body)

        # the attachment name and content should be unchanged
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0].get_filename(), "test.txt")
        self.assertEqual(
            attachments[0].get_payload(decode=True),
            b"This is a test attachment.",
        )


if __name__ == "__main__":
    unittest.main()
