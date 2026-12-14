"""
Unit tests for ip_log_scanner.py (Project Activity 4).

Run locally:   python3 -m unittest discover -s tests -v
Run in CI:     see .github/workflows/ci.yml and Jenkinsfile

Test IDs (TC-xx) map to the test-case table in README.md.
"""

import csv
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ip_log_scanner as scanner  # noqa: E402

SAMPLE_LOG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_network.log")


def write_temp(testcase, text, suffix=".log"):
    """Creates a temp file that is removed automatically after the test."""
    handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
    handle.write(text)
    handle.close()
    testcase.addCleanup(os.remove, handle.name)
    return handle.name


def run_main(argv):
    """Runs main() and returns (exit_code, captured_stdout)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = scanner.main(argv)
    return code, buf.getvalue()


class TestValidateIpToken(unittest.TestCase):
    def test_tc01_valid_ipv4(self):
        r = scanner.validate_ip_token("192.168.1.45")
        self.assertEqual((r["status"], r["version"], r["category"]), ("Valid", "IPv4", "Private"))

    def test_tc02_valid_ipv6_is_compressed(self):
        r = scanner.validate_ip_token("2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertEqual(r["status"], "Valid")
        self.assertEqual(r["version"], "IPv6")
        self.assertEqual(r["normalized_ip"], "2001:db8::1")

    def test_tc03_cidr_network(self):
        r = scanner.validate_ip_token("10.20.30.0/24")
        self.assertEqual(r["status"], "Valid")
        self.assertEqual(r["network"], "10.20.30.0/24")

    def test_tc04_invalid_octet(self):
        for bad in ("999.168.1.10", "256.300.1.5"):
            with self.subTest(bad=bad):
                r = scanner.validate_ip_token(bad)
                self.assertEqual((r["status"], r["category"]), ("Invalid", "Malformed IP"))
                self.assertEqual(r["normalized_ip"], "N/A")

    def test_tc05_invalid_cidr_prefix(self):
        self.assertEqual(scanner.validate_ip_token("10.0.0.1/99")["status"], "Invalid")

    def test_tc06_invalid_ipv6(self):
        self.assertEqual(scanner.validate_ip_token("2001:db8::zzzz")["status"], "Invalid")


class TestClassifyIp(unittest.TestCase):
    def test_tc07_categories(self):
        cases = {
            "127.0.0.1": "Loopback",
            "::1": "Loopback",
            "224.0.0.1": "Multicast",
            "ff02::1": "Multicast",
            "169.254.1.1": "Link-Local",
            "fe80::1": "Link-Local",
            "10.0.0.1": "Private",
            "172.16.5.4": "Private",
            "8.8.8.8": "Public (Global)",
            "2606:4700:4700::1111": "Public (Global)",
        }
        for ip, expected in cases.items():
            with self.subTest(ip=ip):
                self.assertEqual(scanner.validate_ip_token(ip)["category"], expected)


class TestExtractCandidates(unittest.TestCase):
    def test_tc08_timestamp_is_not_an_ip(self):
        self.assertEqual(scanner.extract_candidates("2026-12-14 08:15:22 INFO started"), [])

    def test_tc09_multiple_ips_on_one_line(self):
        line = "Local health check from 127.0.0.1 and ::1"
        self.assertEqual(scanner.extract_candidates(line), ["127.0.0.1", "::1"])

    def test_tc10_ip_embedded_in_word_is_ignored(self):
        self.assertEqual(scanner.extract_candidates("host1.2.3.4abc"), [])

    def test_tc11_line_without_ip(self):
        self.assertEqual(scanner.extract_candidates("Nothing to see here"), [])


class TestScanFile(unittest.TestCase):
    def test_tc12_sample_log_counts(self):
        results = scanner.scan_file(SAMPLE_LOG)
        self.assertEqual(len(results), 9)
        self.assertEqual(sum(r["status"] == "Valid" for r in results), 7)
        self.assertEqual(sum(r["status"] == "Invalid" for r in results), 2)
        self.assertEqual(results[0]["line_number"], 1)

    def test_tc13_comments_and_blank_lines_skipped(self):
        path = write_temp(self, "# 1.1.1.1 comment\n\n8.8.8.8\n")
        results = scanner.scan_file(path)
        self.assertEqual([r["raw_input"] for r in results], ["8.8.8.8"])
        self.assertEqual(results[0]["line_number"], 3)

    def test_tc14_empty_file(self):
        self.assertEqual(scanner.scan_file(write_temp(self, "")), [])


class TestFilterAndDedup(unittest.TestCase):
    def setUp(self):
        self.results = scanner.scan_file(SAMPLE_LOG)

    def test_tc15_filter_only_invalid(self):
        out = scanner.filter_results(self.results, only="invalid")
        self.assertEqual(len(out), 2)
        self.assertTrue(all(r["status"] == "Invalid" for r in out))

    def test_tc16_filter_by_version(self):
        v6 = scanner.filter_results(self.results, version="6")
        self.assertTrue(v6 and all(r["version"] == "IPv6" for r in v6))
        v4 = scanner.filter_results(self.results, version="4")
        self.assertTrue(v4 and all(r["version"] == "IPv4" for r in v4))

    def test_tc17_default_filter_returns_everything(self):
        self.assertEqual(scanner.filter_results(self.results), self.results)

    def test_tc18_dedup_uses_normalized_ipv6(self):
        path = write_temp(self, "a 2001:0db8::0001\nb 2001:db8::1\nc 999.1.1.1\nd 999.1.1.1\n")
        out = scanner.deduplicate_results(scanner.scan_file(path))
        self.assertEqual(len(out), 2)


class TestExporters(unittest.TestCase):
    def test_tc19_csv_export(self):
        out = write_temp(self, "", ".csv")
        scanner.export_to_csv(scanner.scan_file(SAMPLE_LOG), out)
        with open(out, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 9)
        self.assertEqual(list(rows[0].keys()), [
            "line_number", "raw_input", "status", "version", "normalized_ip", "network", "category"])

    def test_tc20_json_export(self):
        out = write_temp(self, "", ".json")
        scanner.export_to_json(scanner.scan_file(SAMPLE_LOG), out)
        with open(out, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(len(data), 9)
        self.assertEqual(data[0]["normalized_ip"], "192.168.1.45")


class TestCli(unittest.TestCase):
    def test_tc21_missing_file_returns_1(self):
        code, out = run_main(["definitely_missing.log"])
        self.assertEqual(code, 1)
        self.assertIn("File not found", out)

    def test_tc22_success_creates_report(self):
        out_path = write_temp(self, "", ".json")
        code, _ = run_main([SAMPLE_LOG, out_path, "--format", "json"])
        self.assertEqual(code, 0)
        with open(out_path, encoding="utf-8") as f:
            self.assertEqual(len(json.load(f)), 9)

    def test_tc23_fail_on_invalid(self):
        out_path = write_temp(self, "", ".csv")
        code, _ = run_main([SAMPLE_LOG, out_path, "--fail-on-invalid"])
        self.assertEqual(code, 2)

    def test_tc24_fail_on_invalid_passes_on_clean_log(self):
        clean = write_temp(self, "ok 8.8.8.8\n")
        out_path = write_temp(self, "", ".csv")
        code, _ = run_main([clean, out_path, "--fail-on-invalid"])
        self.assertEqual(code, 0)

    def test_tc25_filter_flags_via_cli(self):
        out_path = write_temp(self, "", ".json")
        run_main([SAMPLE_LOG, out_path, "--format", "json", "--only", "invalid"])
        with open(out_path, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(len(data), 2)

    def test_tc26_bad_option_value_exits(self):
        with self.assertRaises(SystemExit):
            with redirect_stderr(io.StringIO()):
                scanner.main([SAMPLE_LOG, "--format", "xml"])


if __name__ == "__main__":
    unittest.main()
