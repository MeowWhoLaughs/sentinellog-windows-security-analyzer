
import argparse
import json

from pathlib import Path
from analyzer import load_logs, analyze_logs


def main():

    parser = argparse.ArgumentParser(
        description="SentinelLog Windows Security Log Analyzer"
    )

    parser.add_argument(
        "--input",
        default="data/sample_logs.csv",
        help="Path to the security CSV file"
    )

    parser.add_argument(
        "--output",
        default="reports/security_report.json",
        help="Path to save the JSON report"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="Detection time window in minutes"
    )

    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("Threshold and window must be positive.")

    print("\n=== SENTINELLOG SECURITY ANALYZER ===")

    events = load_logs(args.input)

    report = analyze_logs(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    output_path = Path(args.output)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as file:

        json.dump(report, file, indent=4)

    print("\nAnalysis completed.")

    print("Total events:", report["total_events"])
    print("Failed logins:", report["failed_logins"])
    print("Successful logins:", report["successful_logins"])
    print("Account lockouts:", report["account_lockouts"])

    print("\nSecurity alerts:")

    for alert in report["alerts"]:
        print(
            alert["severity"],
            "-",
            alert["type"]
        )

    print("\nReport saved to:", output_path)


if __name__ == "__main__":
    main()
