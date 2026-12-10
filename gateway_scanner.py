import smtplib
import sys

from email import policy
from email.parser import BytesParser

from email_checker import analyze_email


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

        category = result["classification"]["category"]
        risk = result["risk"]

        # Add the category to the email as a header.
        message = BytesParser(policy=policy.SMTP).parsebytes(raw_email)

        # Remove any existing copies of our header.
        while "X-PhishNet-Category" in message:
            del message["X-PhishNet-Category"]

        message["X-PhishNet-Category"] = category

        # Deliver the message to Mailpit on this machine.
        with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as server:
            refused = server.sendmail(
                sender,
                [recipient],
                message.as_bytes(),
            )

        if refused:
            print("Mailpit did not accept the message.", file=sys.stderr)
            return 75

        print(f"Local category: {category}")
        print(f"Local risk: {risk}")
        print("Message accepted by Mailpit.")
        return 0

    except Exception as error:
        print(f"Scanning or delivery failed: {error}", file=sys.stderr)
        return 75


if __name__ == "__main__":
    sys.exit(main())
