import argparse
from collections import Counter
from pathlib import Path

from email_checker import analyze_email


def evaluate_folder(folder):
    counts = Counter()
    errors = Counter()

    # SpamAssassin email filenames begin with a number
    files = sorted(
        path for path in folder.iterdir()
        if path.is_file() and path.name[0].isdigit()
    )

    for path in files:
        try:
            result = analyze_email(path.read_bytes())
            category = result["classification"]["category"]
            counts[category] += 1
        except Exception as error:
            counts["Could not analyze"] += 1
            error_description = f"{type(error).__name__}: {error}"
            errors[error_description] += 1

    return len(files), counts, errors


def print_results(label, total, counts, errors):
    print(f"\n{label}")
    print("-" * len(label))
    print(f"Messages found: {total}")

    for category in (
        "Regular Mail",
        "Spam",
        "Phishing",
        "Needs review",
        "Could not analyze",
    ):
        print(f"{category}: {counts[category]}")

    if errors:
        print("\nError types:")
        for error_name, count in errors.most_common():
            print(f"  {error_name}: {count}")


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate the local checker on SpamAssassin emails."
    )
    parser.add_argument(
        "dataset_dir",
        type=Path,
        help="Folder containing easy_ham and spam",
    )
    args = parser.parse_args()

    ham_folder = args.dataset_dir / "easy_ham"
    spam_folder = args.dataset_dir / "spam"

    if not ham_folder.is_dir() or not spam_folder.is_dir():
        parser.error("Dataset folder must contain easy_ham and spam folders.")

    ham_total, ham_counts, ham_errors = evaluate_folder(ham_folder)
    spam_total, spam_counts, spam_errors = evaluate_folder(spam_folder)

    print("PhishNet local-checker evaluation")
    print("These results do not include Jev or the Postfix gateway.")

    print_results(
        "Legitimate email set",
        ham_total,
        ham_counts,
        ham_errors,
    )

    print_results(
        "Spam email set",
        spam_total,
        spam_counts,
        spam_errors,
    )


if __name__ == "__main__":
    main()