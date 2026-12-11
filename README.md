# PhishNet

PhishNet is a prototype email security gateway. It checks email headers
and links for warning signs, uses Jev for a second assessment, and adds
a warning to the email before delivering it to a Mailpit test inbox.

## How it works

1. Postfix receives a test email.
2. Postfix passes the email to `gateway_scanner.py`.
3. `email_checker.py` checks sender information and links.
4. Jev provides phishing and spam estimates.
5. PhishNet adds a warning banner.
6. The message is delivered to Mailpit.

## Project files

- `gateway_scanner.py`: Gateway processing and warning banners.
- `email_checker.py`: Sender and link checks.
- `demo/analyzer.py`: Jev review and classification functions.
- `demo/send_demo_email.py`: Example messages used by the analyzer.
- `evaluate_local.py`: Evaluates the local scanner.
- `evaluate_jev.py`: Evaluates the local scanner with Jev.
- `evaluate_phishing_pot.py`: Evaluates a phishing-pot sample.
- `tests/`: Automated checks for project behavior.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

## Scope

This is a prototype tested with Postfix and Mailpit on an Ubuntu VM.
It is not connected to a personal Gmail inbox.