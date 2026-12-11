from email.message import EmailMessage
from pathlib import Path

message = EmailMessage()

message["From"] = "alex@phishnet.test"
message["To"] = "student@mailpit.test"
message["Subject"] = "PhishNet attachment test"

# plain-text version
message.set_content(
    "Hello Sam,\n\nPlease see the attached test file.\n"
)

# HTML version
message.add_alternative(
    """
    <html>
      <body>
        <h2>Hello Sam</h2>
        <p>Please see the <strong>attached test file</strong>.</p>
      </body>
    </html>
    """,
    subtype="html",
)

# small harmless attachment
message.add_attachment(
    b"This is a test attachment.",
    maintype="text",
    subtype="plain",
    filename="test.txt",
)

Path("attachment_test.eml").write_bytes(message.as_bytes())

print("Created attachment_test.eml")