import argparse
import os
import random
from collections import Counter
from pathlib import Path

from email_checker import analyze_email
from demo.analyzer import final_decision, jev_review


def choose_files(folder, count, randomizer):
    files = sorted(
        path for path in folder.iterdir()
        if path.is_file() and path.name[0].isdigit()
    )

    if len(files) < count:
        raise ValueError(
            f"{folder} has only {len(files)} messages; "
            f"{count} were requested."
        )

    return randomizer.sample(files, count)


def evaluate(label, files):
    decisions = Counter()
    failures = Counter()
    review_reasons = Counter()
    input_stats = Counter()

    print(f"\nTesting {label}: {len(files)} messages")

    for number, path in enumerate(files, start=1):
        try:
            raw_email = path.read_bytes()
            local = analyze_email(raw_email)
            jev = jev_review(raw_email, local)
            if jev.get("verdict"):
                input_stats["Jev returned a verdict"] += 1

                if jev.get("input_truncated"):
                    input_stats["Input shortened"] += 1
                else:
                    input_stats["Input not shortened"] += 1

            if not jev.get("verdict"):
                status = jev.get(
                    "status",
                    "Jev returned no verdict or status",
                )
                failures[status] += 1

            decision = final_decision({
                **local,
                "jev": jev,
            })

            decisions[decision["category"]] += 1
            if decision["category"] == "Needs review":
                review_reasons[decision["reason"]] += 1

        except Exception as error:
            decisions["Could not analyze"] += 1
            failures[type(error).__name__] += 1

        print(f"\rProcessed {number}/{len(files)}", end="", flush=True)

    print()

    for category in (
        "Regular Mail",
        "Spam",
        "Phishing",
        "Needs review",
        "Could not analyze",
    ):
        print(f"  {category}: {decisions[category]}")

    print("\n  Jev input:")
    print(f"    Returned a verdict: {input_stats['Jev returned a verdict']}")
    print(f"    Input shortened: {input_stats['Input shortened']}")
    print(f"    Input not shortened: {input_stats['Input not shortened']}")

    if review_reasons:
        print("\n  Reasons for review:")
        for reason, count in review_reasons.most_common():
            print(f"    {reason}: {count}")
            
    if failures:
        print("  Problems:")
        for name, count in failures.most_common():
            print(f"    {name}: {count}")


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate Jev and local decisions on a small email sample."
    )
    parser.add_argument(
        "dataset_dir",
        type=Path,
        help="Folder containing easy_ham and spam",
    )
    parser.add_argument(
        "--per-group",
        type=int,
        default=10,
        help="Number of messages to test from each group",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for repeatable sample selection",
    )
    args = parser.parse_args()

    if args.per_group < 1:
        parser.error("--per-group must be at least 1")

    if not os.environ.get("TYPESAFE_API_KEY", "").strip():
        parser.error("TYPESAFE_API_KEY is not set")

    ham_folder = args.dataset_dir / "easy_ham"
    spam_folder = args.dataset_dir / "spam"

    if not ham_folder.is_dir() or not spam_folder.is_dir():
        parser.error("Dataset folder must contain easy_ham and spam")

    randomizer = random.Random(args.seed)

    ham_files = choose_files(
        ham_folder,
        args.per_group,
        randomizer,
    )
    spam_files = choose_files(
        spam_folder,
        args.per_group,
        randomizer,
    )

    print("PhishNet local + Jev evaluation")
    print(f"Sample seed: {args.seed}")
    print("Messages are sent to Jev; they are not delivered to Mailpit.")

    evaluate("legitimate email set", ham_files)
    evaluate("spam email set", spam_files)


if __name__ == "__main__":
    main()