# PhishNet

PhishNet checks an email’s sender and links for signs of phishing. Run the checker on an `.eml` file, or use the Mailpit demo to see how messages are tagged and reviewed in an inbox. The demo supports an optional second review from TypeSafe’s Jev service.

## Run the email checker

From the repository root, run this with Python 3.10 or later:

```sh
python3 email_checker.py path/to/message.eml
```

The checker prints a JSON report with a risk rating, a score, and its sender and link findings.

## Run the Mailpit demo

Start Docker and run the following from the repository root:

```sh
docker compose up --build -d --wait
```

1. Open the [demo controls](http://localhost:8080/demo) and send a legitimate or phishing example. You can also write a test email for the local inbox.
2. Open the [Mailpit inbox](http://localhost:8026/) and wait for the verdict tag. Select **View analysis** to see the report in a new tab. Refresh the inbox if the tag takes a few seconds to appear.
3. Run `docker compose stop` when you’re done. The inbox and reports are saved between runs.

After the initial build, Mac users can double-click **Start Demo.command** and **Stop Demo.command** in `demo/`. The start script opens the inbox and demo controls. On any platform, start prebuilt images with `docker compose up -d --no-build --pull never --wait`. Rebuild after code changes.

You can also send the two bundled examples from the repository root:

```sh
python3 -m demo.send_demo_email legitimate
python3 -m demo.send_demo_email phishing
```

If you already used the demo from the old `mailpit-jev-demo/` folder and want to reuse its inbox and reports, set `COMPOSE_PROJECT_NAME=mailpit-jev-demo` in a private `.env` at the repository root before starting the reorganized project. Stop any running old stack and use the build command above the first time.

### Optional Jev review

Add `TYPESAFE_API_KEY=your_key_here` to a private `.env` beside `compose.yaml`, or export the variable in your shell. Run `docker compose up -d --build analyzer` and send a fresh test message. Existing reports keep their original analysis.

When Jev is enabled, the analyzer sends each new message’s headers, text and HTML bodies, attachment metadata, and local findings to TypeSafe. Attachment contents stay in Mailpit. Use synthetic messages in a dedicated demo inbox.

The report shows Jev’s phishing likelihood, signal estimates, and educational advice alongside the local checks. The demo labels a message likely phishing at 80% or higher and likely legitimate at 20% or lower, unless the local checks flag high risk. Other results go to review. If a configured Jev request fails, the local report remains available and the message is marked for review.

## Repository layout

| Path | Purpose |
| --- | --- |
| `email_checker.py` | Standalone sender and link checks and the `.eml` command-line interface |
| `demo/` | Analyzer service, sample messages, and macOS launch scripts |
| `docker/` | Image definitions and the Mailpit patch that opens **View analysis** |
| `compose.yaml` | Runs the analyzer and Mailpit together |
| `tests/` | Analyzer unit tests |

The custom Mailpit image builds [Mailpit](https://github.com/axllent/mailpit) version 1.33.0 from commit `364916b15e80a8bac1e7b0ab66a4f2b3d7d745c2`. Mailpit is MIT licensed. The patch changes how **View analysis** opens. Other tags still filter the inbox.

## Run the tests

From the repository root:

```sh
python3 -m unittest discover -s tests -v
```
