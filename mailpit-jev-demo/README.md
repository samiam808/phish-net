# Mailpit phishing-analysis demonstration

This standalone demonstration keeps Mailpit as the inbox. A local analyzer checks each incoming email, adds a risk tag and a `View analysis` tag, and serves a plain HTML report. The custom Mailpit image changes only the `View analysis` tag so it opens that report in a new browser tab. All other Mailpit tags retain their normal filtering behavior.

The Mailpit build is pinned to version 1.33.0, commit `364916b15e80a8bac1e7b0ab66a4f2b3d7d745c2`. Mailpit is MIT licensed. Its source is downloaded from the official repository while the image is built.

## Presentation

On the Mac, open Docker Desktop, then double-click **Start Demo.command** in Finder. It starts the prebuilt containers and opens Mailpit and the [demo controls](http://localhost:8080/demo). 

1. Click **Send legitimate example**, then **Send phishing example**.
2. In [Mailpit](http://localhost:8026/), wait for the verdict tag, then click **View analysis**. Refresh the inbox if the tag is still missing after a few seconds.
3. For a live example, use **Write a test email** to enter a From address, an optional Reply-To address, a subject, and a message. The form sends to the local demo inbox.
4. Double-click **Stop Demo.command** when finished. The inbox and reports will be available next time.

## Rehearsal setup

On a new machine, or after code changes, build the images from this directory before the presentation:

```sh
docker compose up --build -d --wait
```

On Windows or Ubuntu, start the prebuilt demo with `docker compose up -d --no-build --pull never --wait`, open the two addresses above, and stop it with `docker compose stop`.

## Send test messages

```sh
python3 send_demo_email.py phishing
python3 send_demo_email.py legitimate
```

Wait briefly for analysis. The message will receive a risk tag and a `View analysis` tag. Click `View analysis` to open the report at <http://localhost:8080>.

## Enable Jev

Set `TYPESAFE_API_KEY` in your shell or put `TYPESAFE_API_KEY=your_key_here` in a private `.env` file beside `compose.yaml`. Run `docker compose up -d --build analyzer`, then send a fresh test message. Existing reports retain the analysis they were saved with.

With a key configured, each new message sends its headers, text and HTML bodies, attachment metadata, and local findings to TypeSafe. Attachments stay in Mailpit. Use a dedicated demo inbox with synthetic messages.

The report shows Jev's phishing likelihood, individual signal estimates, and educational advice alongside the local checks. The demo labels messages likely phishing at 80% or above, and likely legitimate at 20% or below unless local checks indicate high risk. Other results go to review. These thresholds are starting points for the demo. If Jev is unavailable, the report shows the local checks and Mailpit marks the message for review.
