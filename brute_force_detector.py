import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path


THRESHOLD = 5
DEFAULT_LOG_PATH = Path(__file__).with_name("sample_logs.txt")
FAILED_LOGIN_PATTERN = re.compile(r"\bfailed\s+login\b", re.IGNORECASE)
IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def analyze_logs(file_path, threshold=THRESHOLD):
    if type(threshold) is not int or threshold < 1:
        raise ValueError("threshold must be a positive integer")

    attempts = Counter()
    with Path(file_path).open("r", encoding="utf-8-sig") as log_file:
        for line in log_file:
            if not FAILED_LOGIN_PATTERN.search(line):
                continue
            for candidate in IPV4_PATTERN.findall(line):
                try:
                    ip = str(ipaddress.IPv4Address(candidate))
                except ipaddress.AddressValueError:
                    continue
                attempts[ip] += 1
                break

    report = {}
    for ip, count in sorted(attempts.items(), key=lambda item: (-item[1], item[0])):
        if count >= threshold:
            report[ip] = {
                "failed_attempts": count,
                "severity": "High" if count >= 10 else "Medium",
            }
    return report


def write_report(report, output_path):
    output_path = Path(output_path)
    serialized = json.dumps(report, indent=4) + "\n"
    with output_path.open("x", encoding="utf-8", newline="\n") as report_file:
        report_file.write(serialized)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Summarize repeated failed-login events from a UTF-8 log."
    )
    parser.add_argument(
        "-i",
        "--input",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help="log file (default: bundled synthetic sample_logs.txt)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="new JSON report path; existing files are never overwritten",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=THRESHOLD,
        help="minimum count to include (default: 5)",
    )
    args = parser.parse_args(argv)
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    try:
        report = analyze_logs(args.input, args.threshold)
        write_report(report, args.output)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.exit(2, "error: unable to analyze or write report: {}\n".format(exc))

    print("JSON report written to {!s}".format(args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
