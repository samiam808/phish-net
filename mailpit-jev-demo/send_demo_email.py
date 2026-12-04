import argparse
import os
import smtplib
from email.message import EmailMessage

DEMO_RECIPIENT = "student@example.test"


def message(kind: str) -> EmailMessage:
    email = EmailMessage()
    email["To"] = DEMO_RECIPIENT
    if kind == "phishing":
        email["From"] = "Microsoft Security <security@microsoft-support.test>"
        email["Reply-To"] = "Help Desk <support@account-verification.test>"
        email["Subject"] = "Urgent: Verify your account"
        email.set_content(
            "Your account will be disabled within 24 hours.\n\n"
            "Verify your password here: http://192.0.2.10/login\n"
        )
    else:
        email["From"] = "Library <notices@school.example>"
        email["Subject"] = "Your library book is due Friday"
        email.set_content("This is a reminder that your library book is due Friday.\n")
    return email


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Send a demonstration email to Mailpit.")
    parser.add_argument("kind", choices=("phishing", "legitimate"))
    args = parser.parse_args()
    port = int(os.environ.get("MAILPIT_SMTP_PORT", "1026"))
    with smtplib.SMTP("localhost", port) as smtp:
        smtp.send_message(message(args.kind))
    print(f"Sent {args.kind} demonstration email to Mailpit.")
