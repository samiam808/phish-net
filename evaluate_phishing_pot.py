import argparse
import os
import random
from pathlib import Path

from evaluate_jev import evaluate


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate a sample of Phishing Pot emails."
    )

    parser.add_argument(
        "email_folder",
        type=Path,
        help="Path to phishing_pot/email",
    )

    parser.add_argument(
        "--count",
        type=int,
        default=30,
        help="Number of emails to evaluate",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for repeatable selection",
    )

    args = parser.parse_args()

    if not os.environ.get("TYPESAFE_API_KEY", "").strip():
        parser.error("TYPESAFE_API_KEY is not set")

    if not args.email_folder.is_dir():
        parser.error("The email folder was not found")

    files = sorted(args.email_folder.rglob("*.eml"))

    if args.count < 1 or args.count > len(files):
        parser.error(f"Choose a count between 1 and {len(files)}")

    selected = random.Random(args.seed).sample(files, args.count)

    print("PhishNet local + Jev: Phishing Pot sample")
    print(f"Sample size: {args.count}")
    print(f"Sample seed: {args.seed}")
    print("These messages are sent to Jev, not delivered to Mailpit.")
    print("The dataset should not be treated as individually verified labels.")

    print("\nSelected filenames:")
    for path in selected:
        print(f"  {path.relative_to(args.email_folder)}")

    evaluate("Phishing Pot", selected)


if __name__ == "__main__":
    main()