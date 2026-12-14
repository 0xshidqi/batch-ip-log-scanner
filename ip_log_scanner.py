"""
Batch IP Validator & Log Scanner - IPv4/IPv6 Address Application
Project Activity 3 - Cisco Networking Academy (Social Coding)

Description:
    Reads a text or server log file, extracts and validates IPv4 and IPv6 addresses,
    classifies each IP (Private, Public, Loopback, Link-Local, Multicast, or Invalid),
    prints a summary to the console, and exports the results to a CSV report.

Usage:
    python3 ip_log_scanner.py <input_file> [output_csv]
    Example: python3 ip_log_scanner.py sample_network.log ip_report.csv
"""

import csv
import ipaddress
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

            # Find all IP-like tokens in the current log line
            matches = IP_CANDIDATE_PATTERN.findall(stripped)
            for token in matches:
                # Ignore false positives like bare "::" or timestamps (e.g., 12:30:45)
                if token.count(":") == 2 and all(part.isdigit() for part in token.split(":")):
                    continue
                record = validate_ip_token(token)
                record["line_number"] = line_num
                results.append(record)

    return results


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
    print(f"\nDetailed CSV report saved to: {output_csv}")
    print("==============================================\n")


def main() -> None:
    """Main entry point for CLI execution."""
    if len(sys.argv) < 2:
        print("Usage: python3 ip_log_scanner.py <input_file> [output_csv]")
        print("Example: python3 ip_log_scanner.py sample_network.log ip_report.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    output_csv = sys.argv[2] if len(sys.argv) >= 3 else "ip_scan_report.csv"

    if not os.path.isfile(input_file):
        print(f"[ERROR] File not found: {input_file}")
        sys.exit(1)

    results = scan_file(input_file)
    export_to_csv(results, output_csv)
    print_summary(results, input_file, output_csv)


if __name__ == "__main__":
    main()
