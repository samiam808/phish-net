# PhishNet

PhishNet is a prototype email security gateway. It scans test emails
before delivering them to a Mailpit inbox.

## How it works

1. The demo page creates a test email and sends it to Postfix.
2. Postfix passes the email to the PhishNet gateway.
3. The local scanner checks the sender and links.
4. Jev provides a second assessment.
5. PhishNet saves the result and adds a warning banner.
6. Mailpit receives the message and shows its category tag.
7. The banner links to a detailed review page.

## Project files

- `send_demo_email.py`: Demo page and test emails.
- `gateway_scanner.py`: Gateway processing and warning banners.
- `email_checker.py`: Local sender and link checks.
- `analyzer.py`: Jev, final decisions, tags, and the review page.

## Start the demo

On the Ubuntu VM, make sure Postfix and Mailpit are running. Then run:

```bash
cd ~/phish-net
python3 analyzer.py
```

Open the demo page in the VM browser:

```text
http://127.0.0.1:8080/demo
```

Mailpit is available at:

```text
http://127.0.0.1:8025
```

## Scope

This is a prototype using a local test inbox. It does not intercept
messages sent to a personal Gmail inbox.