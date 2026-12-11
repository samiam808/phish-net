import unittest

from demo.analyzer import final_decision


class FinalDecisionTests(unittest.TestCase):
    def make_result(self, local_category, verdict, phishing, spam):
        return {
            "classification": {
                "category": local_category,
            },
            "jev": {
                "verdict": verdict,
                "probabilities": {
                    "phishing": phishing,
                    "spam": spam,
                },
                "input_truncated": False,
            },
        }

    def test_low_phishing_and_spam_is_regular_mail(self):
        result = self.make_result(
            "Regular Mail",
            "Low phishing likelihood",
            0.05,
            0.05,
        )

        self.assertEqual(
            final_decision(result)["category"],
            "Regular Mail",
        )

    def test_low_phishing_and_high_spam_is_spam(self):
        result = self.make_result(
            "Regular Mail",
            "Low phishing likelihood",
            0.05,
            0.95,
        )

        self.assertEqual(
            final_decision(result)["category"],
            "Spam",
        )

    def test_likely_phishing_is_flagged(self):
        result = self.make_result(
            "Regular Mail",
            "Likely phishing",
            0.95,
            0.10,
        )

        self.assertEqual(
            final_decision(result)["category"],
            "Phishing",
        )

    def test_shortened_input_goes_to_review(self):
        result = self.make_result(
            "Regular Mail",
            "Low phishing likelihood",
            0.05,
            0.05,
        )
        result["jev"]["input_truncated"] = True

        self.assertEqual(
            final_decision(result)["category"],
            "Needs review",
        )


if __name__ == "__main__":
    unittest.main()