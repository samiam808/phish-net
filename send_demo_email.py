import html
import subprocess
from email.message import EmailMessage
from urllib.parse import parse_qs



# the demo emails all go to this inbox
DEMO_RECIPIENT = "student@mailpit.test"

# demo page can only be opened in vm
DEMO_HOSTS = {"localhost:8080", "127.0.0.1:8080"}


def message(kind: str) -> EmailMessage:
    """three types of demo emails: phishing, spam, and legitimate."""
    email = EmailMessage()
    email["To"] = DEMO_RECIPIENT

    if kind == "phishing":
        email["From"] = (
            "Microsoft Security <security@microsoft-support.test>"
        )
        email["Reply-To"] = (
            "Help Desk <support@account-verification.test>"
        )
        email["Subject"] = "Urgent: Verify your account"
        email.set_content(
            "Your account will be disabled within 24 hours.\n\n"
            "Verify your password here: http://192.0.2.10/login\n"
        )

    elif kind == "spam":
        email["From"] = "Deals <offers@phishnet.test>"
        email["Subject"] = "Exclusive deal - limited time offer"
        email.set_content(
            "Limited time offer! Buy now and save on our products."
        )

    else:
        email["From"] = "Library <notices@school.example>"
        email["Subject"] = "Your library book is due Friday"
        email.set_content(
            "This is a reminder that your library book is due Friday.\n"
        )

    return email

def custom_message(fields: dict[str, list[str]]) -> EmailMessage:
    """Create a custom email to send for testing"""
    email = EmailMessage()
    email["To"] = DEMO_RECIPIENT

    for field, header in (
        ("sender", "From"),
        ("reply_to", "Reply-To"),
        ("subject", "Subject"),
    ):
        value = fields.get(field, [""])[0].strip()

        # reply-to optional
        if field == "reply_to" and not value:
            continue

        if not value or len(value) > 240:
            raise ValueError(f"Enter a valid {header}.")

        email[header] = value

        if field != "subject":
            address_header = email[header]

            if address_header.defects or len(address_header.addresses) != 1:
                raise ValueError(f"Enter a valid {header}.")

            address = address_header.addresses[0]

            if not address.username or not address.domain:
                raise ValueError(f"Enter a complete address in {header}.")

    body = fields.get("body", [""])[0]

    if not body.strip() or len(body) > 4000:
        raise ValueError("Max characters 4000")

    email.set_content(body)
    return email


def demo_page(
        status: str = "",
        fields: dict[str, list[str]] | None = None,
) -> bytes:
    """Make the test-email page"""
    fields = fields or {}

    sender, reply_to, subject, body = (
        html.escape(fields.get(name, [""])[0], quote=True)
        for name in ("sender", "reply_to", "subject", "body")
    )

    return f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PhishNet Demo</title>

    <style>
        body {{
            max-width: 40rem;
            margin: 2rem auto;
            padding: 0 1rem;
            font: 1rem/1.5 Arial, sans-serif;
        }}

        input, textarea {{
            width: 100%;
      box-sizing: border-box;
      font: inherit;
    }}

    button {{
      font: inherit;
      margin: 0 .4rem .4rem 0;
    }}
  </style>
</head>

<body>
  <h1>PhishNet Demo</h1>

  <p>
    <a href="http://127.0.0.1:8025" target="_blank" rel="noopener">
      Open Mailpit
    </a>
  </p>

  <p role="status">{html.escape(status)}</p>

  <h2>Send a sample</h2>

  <form method="post" action="/demo/send">
    <button name="kind" value="legitimate">Safe example</button>
    <button name="kind" value="spam">Spam example</button>
    <button name="kind" value="phishing">Phishing example</button>
  </form>

  <h2>Write a test email</h2>

  <form method="post" action="/demo/send">
    <p>
      <label>
        From
        <input name="sender" required maxlength="240" value="{sender}">
      </label>
    </p>

    <p>
      <label>
        Reply-To (optional)
        <input name="reply_to" maxlength="240" value="{reply_to}">
      </label>
    </p>

    <p>
      <label>
        Subject
        <input name="subject" required maxlength="240" value="{subject}">
      </label>
    </p>

    <p>
      <label>
        Message
        <textarea name="body" rows="6" required maxlength="4000">{body}</textarea>
      </label>
    </p>

    <button name="kind" value="custom">Send test email</button>
  </form>
</body>
</html>""".encode()


def send_demo(handler) -> None:
    """Read the form and send the email to Postfix."""
    host = handler.headers.get("Host")

    if (
        host not in DEMO_HOSTS
        or handler.headers.get("Origin") != f"http://{host}"
    ):
        handler._send(
            403,
            "text/plain; charset=utf-8",
            b"Open the local demo page to send mail.",
        )
        return

    fields = {}

    try:
        length = int(handler.headers.get("Content-Length", "0"))

        if not 0 < length <= 65_536:
            raise ValueError("The demo form could not be read.")

        if handler.headers.get_content_type() != "application/x-www-form-urlencoded":
            raise ValueError("The demo form could not be read.")

        fields = parse_qs(
            handler.rfile.read(length).decode(),
            max_num_fields=8,
        )

        kind = fields.get("kind", ["custom"])[0]

        if kind not in {"legitimate", "spam", "phishing", "custom"}:
            raise ValueError("Choose a sample or write a test email.")

        if kind == "custom":
            email = custom_message(fields)
        else:
            email = message(kind)

    except ValueError as error:
        handler._send(
            400,
            "text/html; charset=utf-8",
            demo_page(str(error), fields),
        )
        return

    try:
        # Postfix sends the email through the PhishNet gateway.
        subprocess.run(
            [
                "/usr/sbin/sendmail",
                "-i",
                "-f",
                "sender@phishnet.test",
                DEMO_RECIPIENT,
            ],
            input=email.as_bytes(),
            check=True,
            timeout=15,
        )

    except (OSError, subprocess.SubprocessError):
        handler._send(
            503,
            "text/html; charset=utf-8",
            demo_page("Postfix could not accept the message.", fields),
        )
        return

    # return to the demo page after postfix accepts the message.
    handler.send_response(303)
    handler.send_header("Location", "/demo?sent")
    handler.send_header("Content-Length", "0")
    handler.end_headers()