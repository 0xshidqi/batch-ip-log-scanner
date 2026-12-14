"""
Batch IP Validator & Log Scanner - IPv4/IPv6 Address Application
Project Activity 3 & 4 - Cisco Networking Academy (Social Coding, Automated Testing)

Description:
    Reads a text or server log file, extracts and validates IPv4 and IPv6 addresses,
    classifies each IP (Private, Public, Loopback, Link-Local, Multicast, or Invalid),
    prints a summary to the console, and exports the results to a CSV report.

Usage:
    python3 ip_log_scanner.py <input_file> [output] [options]

    Examples:
        python3 ip_log_scanner.py sample_network.log ip_report.csv
        python3 ip_log_scanner.py sample_network.log report.json --format json
        python3 ip_log_scanner.py sample_network.log --only invalid --unique
        python3 ip_log_scanner.py sample_network.log --fail-on-invalid   # exit code 2 if invalid IPs found

Exit codes:
    0 = success, 1 = input error (file not found), 2 = invalid IPs found (--fail-on-invalid)

Tests:
    python3 -m unittest discover -s tests -v
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
from collections import Counter


# Regex pattern to capture candidate IPv4, IPv6, and malformed IP-like tokens
IP_CANDIDATE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|"
    r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?)"
    r"(?![A-Za-z0-9:.])"
)


def classify_ip(ip_obj) -> str:
    """
    Classifies a valid IPv4Address or IPv6Address object into standard categories.

    Args:
        ip_obj (IPv4Address | IPv6Address): Parsed IP address object.

    Returns:
        str: Category label of the IP address.
    """
    if ip_obj.is_loopback:
        return "Loopback"
    if ip_obj.is_multicast:
        return "Multicast"
    if ip_obj.is_link_local:
        return "Link-Local"
    if ip_obj.is_private:
        return "Private"
    if ip_obj.is_global:
        return "Public (Global)"
    return "Reserved / Special"


def validate_ip_token(token: str) -> dict:
    """
    Validates a single IP string (with or without CIDR prefix) and returns metadata.

    Args:
        token (str): Raw IP string extracted from a log or list file.

    Returns:
        dict: Validation result containing raw input, status, version, normalized IP, and category.
    """
    try:
        # ip_interface supports both plain IPs (192.168.1.1) and CIDR (192.168.1.1/24)
        interface = ipaddress.ip_interface(token)
        ip_obj = interface.ip
        return {
            "raw_input": token,
            "status": "Valid",
            "version": f"IPv{ip_obj.version}",
            "normalized_ip": ip_obj.compressed,
            "network": str(interface.network),
            "category": classify_ip(ip_obj),
        }
    except ValueError:
        return {
            "raw_input": token,
            "status": "Invalid",
            "version": "N/A",
            "normalized_ip": "N/A",
            "network": "N/A",
            "category": "Malformed IP",
        }


def extract_candidates(line: str) -> list:
    """
    Extracts IPv4/IPv6 candidate tokens from one line of text.

    Timestamps such as 08:15:22 look like IPv6 to the regex, so they are filtered out here.

    Args:
        line (str): A single line from a log file.

    Returns:
        list[str]: Candidate IP tokens (not yet validated), in order of appearance.
    """
    tokens = []
    for token in IP_CANDIDATE_PATTERN.findall(line):
        if token.count(":") == 2 and all(part.isdigit() for part in token.split(":")):
            continue
        tokens.append(token)
    return tokens


def scan_file(filepath: str) -> list:
    """
    Reads a file line by line, extracts IP candidates, and validates each entry.

    Args:
        filepath (str): Path to the input .txt or .log file.

    Returns:
        list[dict]: List of validation result dictionaries with line numbers.
    """
    results = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
        for line_num, line in enumerate(file, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            for token in extract_candidates(stripped):
                record = validate_ip_token(token)
                record["line_number"] = line_num
                results.append(record)

    return results


def filter_results(results: list, only: str = "all", version: str = "all") -> list:
    """
    Filters scan results by validation status and/or IP version. (Backlog feature F2)

    Args:
        results (list[dict]): Records from scan_file().
        only (str): "all", "valid", or "invalid".
        version (str): "all", "4", or "6". Invalid records have no version and are
            kept only when version == "all".

    Returns:
        list[dict]: Filtered records (original order preserved).
    """
    filtered = results
    if only != "all":
        wanted = only.capitalize()
        filtered = [r for r in filtered if r["status"] == wanted]
    if version != "all":
        filtered = [r for r in filtered if r["version"] == f"IPv{version}"]
    return filtered


def deduplicate_results(results: list) -> list:
    """
    Keeps only the first occurrence of each IP. (Backlog feature F3)

    Valid IPs are compared by their normalized form (so 2001:0db8::0001 and
    2001:db8::1 count as the same address); invalid tokens by their raw text.

    Args:
        results (list[dict]): Records from scan_file().

    Returns:
        list[dict]: Records with duplicates removed (original order preserved).
    """
    seen = set()
    unique = []
    for record in results:
        key = record["normalized_ip"] if record["status"] == "Valid" else record["raw_input"]
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique


def export_to_csv(results: list, output_path: str) -> None:
    """
    Exports the scan results to a structured CSV file.

    Args:
        results (list[dict]): Validated IP records.
        output_path (str): Destination CSV file path.
    """
    fieldnames = [
        "line_number",
        "raw_input",
        "status",
        "version",
        "normalized_ip",
        "network",
        "category",
    ]
    with open(output_path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def export_to_json(results: list, output_path: str) -> None:
    """
    Exports the scan results to a JSON file. (Backlog feature F1)

    Args:
        results (list[dict]): Validated IP records.
        output_path (str): Destination JSON file path.
    """
    with open(output_path, "w", encoding="utf-8") as jsonfile:
        json.dump(results, jsonfile, indent=2, ensure_ascii=False)
        jsonfile.write("\n")


def print_summary(results: list, input_file: str, output_csv: str) -> None:
    """Prints a concise summary report of the scan to the terminal."""
    total = len(results)
    valid_records = [r for r in results if r["status"] == "Valid"]
    invalid_records = [r for r in results if r["status"] == "Invalid"]
    ipv4_count = sum(1 for r in valid_records if r["version"] == "IPv4")
    ipv6_count = sum(1 for r in valid_records if r["version"] == "IPv6")
    unique_valid = len({r["normalized_ip"] for r in valid_records})
    category_counts = Counter(r["category"] for r in valid_records)

    print("\n==============================================")
    print("   Batch IP Validator & Log Scanner Report    ")
    print("==============================================")
    print(f"Input File          : {input_file}")
    print(f"Total IPs Scanned   : {total}")
    print(f"Valid IPs           : {len(valid_records)} (Unique: {unique_valid})")
    print(f"  - IPv4            : {ipv4_count}")
    print(f"  - IPv6            : {ipv6_count}")
    print(f"Invalid IPs         : {len(invalid_records)}")
    print("\nBreakdown by Category (Valid IPs):")
    for cat, count in category_counts.most_common():
        print(f"  - {cat:<18}: {count}")
    print(f"\nDetailed report saved to: {output_csv}")
    print("==============================================\n")


def build_parser() -> argparse.ArgumentParser:
    """Builds the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Scan a log file for IPv4/IPv6 addresses, validate and classify them."
    )
    parser.add_argument("input_file", help="Path to the .log / .txt file to scan")
    parser.add_argument(
        "output",
        nargs="?",
        default=None,
        help="Output report path (default: ip_scan_report.<format>)",
    )
    parser.add_argument(
        "--format", choices=["csv", "json"], default="csv", help="Report format (default: csv)"
    )
    parser.add_argument(
        "--only", choices=["all", "valid", "invalid"], default="all",
        help="Only report valid or invalid IPs (default: all)",
    )
    parser.add_argument(
        "--version", choices=["all", "4", "6"], default="all",
        help="Only report IPv4 or IPv6 addresses (default: all)",
    )
    parser.add_argument(
        "--unique", action="store_true", help="Report each distinct IP only once"
    )
    parser.add_argument(
        "--fail-on-invalid", action="store_true",
        help="Exit with code 2 if any invalid IP is found (useful in CI pipelines)",
    )
    return parser


def main(argv=None) -> int:
    """
    Main entry point for CLI execution.

    Args:
        argv (list[str] | None): Arguments (defaults to sys.argv[1:]); injectable for tests.

    Returns:
        int: Process exit code (0 ok, 1 input error, 2 invalid IPs found with --fail-on-invalid).
    """
    args = build_parser().parse_args(argv)

    if not os.path.isfile(args.input_file):
        print(f"[ERROR] File not found: {args.input_file}")
        return 1

    output_path = args.output or f"ip_scan_report.{args.format}"

    results = scan_file(args.input_file)
    # Computed before filtering so --fail-on-invalid always reflects the whole file.
    has_invalid = any(r["status"] == "Invalid" for r in results)

    results = filter_results(results, only=args.only, version=args.version)
    if args.unique:
        results = deduplicate_results(results)

    if args.format == "json":
        export_to_json(results, output_path)
    else:
        export_to_csv(results, output_path)
    print_summary(results, args.input_file, output_path)

    if args.fail_on_invalid and has_invalid:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
