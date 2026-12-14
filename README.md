# Batch IP Validator & Log Scanner

IPv4/IPv6 Address Application - Cisco Networking Academy DEVASC Project (Activity 3 & 4).

A Python CLI that scans a text/server log, extracts IPv4 and IPv6 addresses (with or without CIDR),
validates and classifies them, prints a summary, and exports a CSV or JSON report.
Uses only the Python standard library (`ipaddress`, `re`, `csv`, `json`, `argparse`) - no `pip install` needed.

## Team (Kelompok 2)
| Member | Role |
|---|---|
| Hafidz Hr Shidqi | Project Lead, GitHub maintainer & documentation |
| Aldison Rizky Akbar | Log parser, regex & report export |
| Marsya Adelia Giovani | IP validation, classification & QA testing |

## Usage
```bash
python3 ip_log_scanner.py <input_file> [output] [options]
```
| Option | Description |
|---|---|
| `--format {csv,json}` | Report format (default `csv`) |
| `--only {all,valid,invalid}` | Report only valid or invalid IPs |
| `--version {all,4,6}` | Report only IPv4 or IPv6 |
| `--unique` | Report each distinct IP once (IPv6 compared in compressed form) |
| `--fail-on-invalid` | Exit code `2` if the file contains invalid IPs (for CI) |

Exit codes: `0` ok, `1` input file not found, `2` invalid IPs found (`--fail-on-invalid`).

```bash
python3 ip_log_scanner.py sample_network.log ip_report.csv
python3 ip_log_scanner.py sample_network.log report.json --format json --unique
python3 ip_log_scanner.py sample_network.log --only invalid --fail-on-invalid
```

## Activity 4 - New features (from backlog)
| ID | Feature | Status |
|---|---|---|
| F1 | JSON export (`--format json`) | Done |
| F2 | Filtering by status / IP version (`--only`, `--version`) | Done |
| F3 | De-duplication (`--unique`) | Done |
| F4 | `argparse` CLI + exit codes (`--fail-on-invalid`) for CI use | Done |
| F5 | Unit tests + CI/CD pipeline | Done |
| B1 | Read from stdin / multiple files | Backlog |
| B2 | Colored / table terminal output | Backlog |

## Testing
```bash
python3 -m unittest discover -s tests -v
```
26 unit tests in `tests/test_ip_log_scanner.py`. Key test cases:

| ID | Scenario | Expected result |
|---|---|---|
| TC-01 | Valid IPv4 `192.168.1.45` | Valid, IPv4, Private |
| TC-02 | Valid IPv6 in long form | Valid, normalized to `2001:db8::1` |
| TC-03 | CIDR `10.20.30.0/24` | Valid, network `10.20.30.0/24` |
| TC-04 | Invalid octets `999.168.1.10`, `256.300.1.5` | Invalid / Malformed IP (no crash) |
| TC-07 | Loopback, multicast, link-local, private, public | Correct category for each |
| TC-08 | Timestamp `08:15:22` | Not treated as an IPv6 address |
| TC-12 | `sample_network.log` | 9 tokens: 7 valid, 2 invalid |
| TC-15/16 | `--only invalid`, `--version 6` | Only matching records |
| TC-18 | `2001:0db8::0001` and `2001:db8::1` with `--unique` | Counted once |
| TC-19/20 | CSV / JSON export | Correct columns and row count |
| TC-21 | Input file missing | Exit code 1, error message |
| TC-23/24 | `--fail-on-invalid` on dirty / clean log | Exit code 2 / 0 |

## CI/CD pipeline
Flow: **commit -> push to GitHub -> pipeline triggered -> checkout -> set up Python -> run unit tests -> smoke test (CSV + JSON) -> quality-gate check -> pass/fail reported on the commit / pull request.**

* **GitHub Actions** - `.github/workflows/ci.yml`. Runs on every push and pull request to `main`, on Python 3.10 / 3.11 / 3.12. Results appear in the repository's *Actions* tab and as a check on each PR, so a PR with failing tests should not be merged.
* **Jenkins** - `Jenkinsfile` (declarative pipeline: Checkout -> Prepare -> Unit tests -> Smoke test -> Deploy to test environment on `main`). Create a *Pipeline script from SCM* job pointing at this repo; trigger it by GitHub webhook or *Poll SCM*. "Deploy" archives the tool and sample report as build artifacts.

## Project layout
```
ip_log_scanner.py          application (CLI + library functions)
tests/                     unit tests
sample_network.log         sample input
ip_report.csv              sample output
.github/workflows/ci.yml   GitHub Actions pipeline
Jenkinsfile                Jenkins pipeline
```

## Contributing
Feature-branch workflow: `git checkout -b feature/<name>`, push, open a Pull Request to `main`, wait for CI to pass and one peer review, then the Project Lead merges.

## Known limitations
* IPv6 detection is regex-based; unusual formats such as zone IDs (`fe80::1%eth0`) or IPv4-mapped forms may be flagged invalid or missed.
* Addresses in the documentation range (`2001:db8::/32`) are reported as `Private` because Python's `ipaddress` treats them as non-global.
