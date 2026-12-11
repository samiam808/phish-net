import json
import uuid
import smtplib
import sys
import html
import os
import re
from pathlib import Path

from email import policy
from email.parser import BytesParser

from email_checker import analyze_email
from demo.analyzer import _education, final_decision, jev_review

def add_warning_banner(message, category, explanation="", review_url=""):
    # handle basic HTML emails
    if message.is_multipart():
        # leave signed, encrypted, and embedded-message structures alone
        unsupported_types = {
            "multipart/signed",
            "multipart/encrypted",
            "multipart/related",
            "message/rfc822",
        }

        if any(
            part.get_content_type() in unsupported_types
            for part in message.walk()
        ):
            return False

        plain_part = message.get_body(preferencelist=("plain",))
        html_part = message.get_body(preferencelist=("html",))

        if plain_part is None and html_part is None:
            return False

        headings = {
            "Phishing": (
                "Possible phishing",
                "Do not click links or reply until you verify the sender.",
            ),
            "Spam": (
                "Possible spam",
                "Be cautious with unexpected promotional messages.",
            ),
            "Regular Mail": (
                "No listed warning signs found",
                "Continue to verify unexpected requests independently.",
            ),
            "Needs review": (
                "This message needs review",
                "Verify the sender and request before taking action.",
            ),
        }

        heading, advice = headings.get(
            category,
            headings["Needs review"],
        )

        if plain_part is not None:
            original_plain = plain_part.get_content()

            plain_part.set_content(
                f"PHISHNET: {heading}\n"
                f"{advice}\n"
                f"Why: {explanation}\n"
                f"Review: {review_url}\n"
                "\n"
                "----- Original message -----\n"
                f"{original_plain}"
            )

        if html_part is not None:
            # reuse the existing HTML banner logic
            add_warning_banner(html_part, category, explanation, review_url)

        return True

    content_type = message.get_content_type()

    if content_type not in {"text/plain", "text/html"}:
        return False

    original_text = message.get_content()

    styles = {
        "Phishing": (
            "#b00020",
            "#fff0f1",
            "Possible phishing",
            "Do not click links or reply until you verify the sender.",
        ),
        "Spam": (
            "#ca8000",
            "#fff8e8",
            "Possible spam",
            "Be cautious with unexpected promotional messages.",
        ),
        "Regular Mail": (
            "#22803b",
            "#effaf1",
            "No listed warning signs found",
            "Continue to verify unexpected requests independently.",
        ),
        "Needs review": (
            "#64748b",
            "#f2f4f7",
            "This message needs review",
            "Verify the sender and request before taking action.",
        ),
    }

    color, background, heading, advice = styles.get(
        category,
        styles["Needs review"],
    )

    if review_url:
        review_link = (
            f'<p><a href="{html.escape(review_url, quote=True)}">'
            "View PhishNet review</a></p>"
        )
    else:
        review_link = ""

    # add banner to an existing HTML email
    if content_type == "text/html":
        banner = f"""\
<div style="border: 5px solid {color}; padding: 14px; margin-bottom: 16px;">
  <div style="border: 1px solid {color}; background: {background}; padding: 10px;">
    <strong style="color: {color};">PhishNet: {html.escape(heading)}</strong>
    <p>{html.escape(advice)}</p>
    <p><strong>Why:</strong> {html.escape(explanation)}</p>
    {review_link}
  </div>
</div>
"""

        # put the banner immediately after the first body tag
        body_tag = re.search(
            r"<body\b[^>]*>",
            original_text,
            flags=re.IGNORECASE,
        )

        if body_tag:
            position = body_tag.end()
            updated_html = (
                original_text[:position]
                + banner
                + original_text[position:]
            )
        else:
            # some HTML emails dont have the body tag
            updated_html = banner + original_text

        message.set_content(updated_html, subtype="html")
        return True

    # keep a plain-text version for email clients that don't display HTML.
    text_version = (
        f"PHISHNET: {heading}\n"
        f"{advice}\n"
        f"Why: {explanation}\n"
        "\n"
        "----- Original message -----\n"
        f"{original_text}"
    )

    html_version = f"""\
<!doctype html>
<html>
<body style="font-family: Arial, sans-serif; color: #111;">
  <div style="border: 5px solid {color}; padding: 14px;">
    <div style="border: 1px solid {color}; background: {background};
                padding: 10px; margin-bottom: 16px;">
      <strong style="color: {color};">PhishNet: {html.escape(heading)}</strong>
      <p>{html.escape(advice)}</p>
      <p><strong>Why:</strong> {html.escape(explanation)}</p>
      {review_link}
    </div>

    <strong>Original message:</strong>
    <pre style="white-space: pre-wrap; font-family: Arial, sans-serif;">{html.escape(original_text)}</pre>
  </div>
</body>
</html>
"""

    # give the plain-text and HTML versions
    message.set_content(text_version)
    message.add_alternative(html_version, subtype="html")

    return True

def main():
    # The sender and recipient are passed in when the script runs.
    if len(sys.argv) != 3:
        print(
            "Usage: gateway_scanner.py SENDER RECIPIENT",
            file=sys.stderr,
        )
        return 75

    sender = sys.argv[1]
    recipient = sys.argv[2]

    # For this local test, only allow the Mailpit test domain.
    if not recipient.lower().endswith("@mailpit.test"):
        print(
            "Recipient must use the mailpit.test domain.",
            file=sys.stderr,
        )
        return 75

    # Read the email supplied to the script.
    raw_email = sys.stdin.buffer.read()

    if not raw_email:
        print("No email was provided.", file=sys.stderr)
        return 75

    try:
        # Run the existing local email checks.
        result = analyze_email(raw_email)

        # load the jev key from the vm
        key_file = Path("/etc/phishnet/jev.key")

        try:
            os.environ["TYPESAFE_API_KEY"] = key_file.read_text(
                encoding="utf-8"
            ).strip()
        except OSError:
            # if the key isnt available say jev is unavailable
            os.environ.pop("TYPESAFE_API_KEY", None)

        # have jev review the email
        jev = jev_review(raw_email, result)

        if jev.get("verdict"):
            print(f"Jev verdict: {jev['verdict']}")
        else:
            print(f"Jev status: {jev.get('status', 'No verdict returned.')}")

        probabilities = jev.get("probabilities", {})

        if "phishing" in probabilities and "spam" in probabilities:
            print(f"Jev phishing estimate: {probabilities['phishing']:.0%}")
            print(f"Jev spam estimate: {probabilities['spam']:.0%}")

        # combine local and jev findings
        combined = final_decision({
            **result,
            "jev": jev,
        })

        category = combined["category"]
        risk = result["risk"]

                # give this scan a unique ID
        review_id = uuid.uuid4().hex

        review_url = (
            f"http://127.0.0.1:8080/results/{review_id}"
        )

        # save the same information used for the banner
        report = {
            **result,
            "jev": jev,
            "final_decision": combined,
            "message_id": review_id,
            "education": _education(result),
        }

        original_message = BytesParser(
            policy=policy.default
        ).parsebytes(raw_email)

        report["subject"] = str(
            original_message.get("Subject", "")
        )

        # keep the saved reports in the student account
        report_dir = Path(
            os.environ.get(
                "PHISHNET_REPORT_DIR",
                "/home/student/.local/share/phishnet",
            )
        )

        report_dir.mkdir(
            mode=0o700,
            parents=True,
            exist_ok=True,
        )

        report_path = report_dir / f"{review_id}.json"

        with report_path.open("x", encoding="utf-8") as report_file:
            os.chmod(report_path, 0o600)
            json.dump(report, report_file)

        # add the category to the email as a header
        message = BytesParser(policy=policy.SMTP).parsebytes(raw_email)

        # remove any existing copies of our header
        while "X-PhishNet-Category" in message:
            del message["X-PhishNet-Category"]

        message["X-PhishNet-Category"] = category
        while "X-PhishNet-Review-ID" in message:
            del message["X-PhishNet-Review-ID"]

        message["X-PhishNet-Review-ID"] = review_id

        # collect the reasons found by the local sender and link checks
        reasons = [
            finding["reason"]
            for finding in result["sender_check"]["findings"]
        ]

        for link in result["link_checks"]:
            for finding in link["findings"]:
                reasons.append(finding["reason"])

        # include the local spam explanation when it gets triggered
        local_classification = result.get("classification", {})
        if local_classification.get("category") == "Spam":
            reasons.append(local_classification["reason"])

        # include jev when it flags phishing
        if jev.get("verdict") == "Likely phishing":
            reasons.append("Jev assessed this message as likely phishing.")

        # keep the email banner short
        if reasons:
            explanation = " ".join(reasons[:3])
        else:
            explanation = combined["reason"]

        # show jevs estimates when both are available
        probabilities = jev.get("probabilities", {})

        phishing_estimate = probabilities.get("phishing")
        spam_estimate = probabilities.get("spam")

        if phishing_estimate is not None and spam_estimate is not None:
            explanation += (
                f" Jev estimates: phishing {phishing_estimate:.0%}, "
                f"spam {spam_estimate:.0%}."
            )

        if jev.get("input_truncated"):
            explanation += (
                " Some message data was shortened before Jev reviewed it."
            )

        banner_added = add_warning_banner(
            message,
            category,
            explanation,
            review_url,
        )

        if banner_added:
            print("PhishNet warning added.")
        else:
            print("Banner skipped: email is not a simple plain-text message.")

        # send the message to mailpit on this machine
        with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as server:
            refused = server.sendmail(
                sender,
                [recipient],
                message.as_bytes(),
            )

        if refused:
            print("Mailpit did not accept the message.", file=sys.stderr)
            return 75

        print(f"Final category: {category}")
        print(f"Local risk: {risk}")
        print("Message accepted by Mailpit.")
        return 0

    except Exception as error:
        print(f"Scanning or delivery failed: {error}", file=sys.stderr)
        return 75


if __name__ == "__main__":
    sys.exit(main())
