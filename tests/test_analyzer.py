import io
import json
import unittest
from unittest.mock import patch
from urllib.error import URLError

from demo.analyzer import (
    JEV_SIGNALS,
    _education,
    _risk_tag,
    custom_message,
    demo_page,
    jev_review,
    prepare_jev_state,
    render_result,
)


class AnalyzerTests(unittest.TestCase):
    def test_custom_email_goes_to_demo_inbox_and_rejects_header_injection(self):
        fields = {"sender": ["Demo <demo@example.test>"], "subject": ["Rehearsal"],
                  "body": ["A plain text note."], "to": ["outside@example.test"]}
        message = custom_message(fields)
        self.assertEqual(str(message["To"]), "student@example.test")
        self.assertEqual(message.get_content().strip(), "A plain text note.")
        fields["subject"] = ["Rehearsal\r\nBcc: outside@example.test"]
        with self.assertRaises(ValueError):
            custom_message(fields)
        self.assertIn(b"&lt;script&gt;", demo_page(fields={"body": ["<script>"]}))

    @patch.dict("os.environ", {"TYPESAFE_API_KEY": "test-key"})
    @patch("demo.analyzer.build_opener")
    def test_jev_review_sends_body_and_validates_verdict(self, opener):
        answers = {name: {"noul": 0.9} for name in ("phishing", "spam", *JEV_SIGNALS)}
        opener.return_value.open.return_value = io.BytesIO(json.dumps({"answers": answers}).encode())
        review = jev_review(b"Subject: Sample\r\n\r\nDemo body", {"risk": "LOW"})
        self.assertEqual(review["verdict"], "Likely phishing")
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["state"]["body_parts"][0]["text"], "Demo body")
        answers["phishing"]["noul"] = 0.1
        opener.return_value.open.return_value = io.BytesIO(json.dumps({"answers": answers}).encode())
        review = jev_review(b"Subject: Sample\r\n\r\nDemo body", {"risk": "HIGH"})
        self.assertEqual(review["verdict"], "Needs review")

    @patch.dict("os.environ", {"TYPESAFE_API_KEY": "test-key"})
    @patch("demo.analyzer.build_opener")
    def test_failed_call_keeps_message_in_review(self, opener):
        opener.return_value.open.side_effect = URLError("offline")
        review = jev_review(b"Subject: Sample\r\n\r\nDemo body", {"risk": "LOW"})
        self.assertIn("could not", review["status"])
        self.assertEqual(_risk_tag({"jev": review, "risk": "LOW"}), "Needs review")

    def test_education_matches_detected_warning_signs(self):
        result = {
            "sender_check": {"findings": [{"code": "reply_to_domain_mismatch"}]},
            "link_checks": [{"findings": [{"code": "display_mismatch"}]}],
        }

        lessons = _education(result)

        self.assertEqual(len(lessons), 2)
        self.assertIn("different domain", lessons[0])
        self.assertIn("real destination", lessons[1])

    def test_result_page_escapes_email_content(self):
        result = {
            "risk": "HIGH",
            "risk_points": 90,
            "subject": "<script>alert(1)</script>",
            "sender_check": {
                "sender": {"email_address": "sender@example.test"},
                "findings": [],
            },
            "link_checks": [],
            "education": ["Check independently."],
        }

        page = render_result(result)

        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_jev_body_has_its_own_budget(self):
        state = {
            "headers": [("Subject", "x" * 1000)],
            "body_parts": [
                {"content_type": "text/plain", "text": "Important body"}
            ],
            "attachments": [],
            "local_findings": {},
        }

        prepared, shortened = prepare_jev_state(state)

        self.assertEqual(
            prepared["body_parts"][0]["text"],
            "Important body",
        )
        self.assertTrue(shortened)

    def test_jev_state_marks_long_body_as_shortened(self):
        state = {
            "headers": [],
            "body_parts": [
                {"content_type": "text/plain", "text": "x" * 5000}
            ],
            "attachments": [],
            "local_findings": {},
        }

        prepared, shortened = prepare_jev_state(state)

        self.assertTrue(shortened)
        self.assertLess(
            len(prepared["body_parts"][0]["text"]),
            5000,
        )

if __name__ == "__main__":
    unittest.main()
