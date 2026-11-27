# VAPT Automation Tool

Every lab engagement I did started the same way: run Nmap, copy the open ports and versions into a notes file, reformat them into a table for the report. After doing that by hand enough times, I wrote this.

It runs an **Nmap service/version scan** against one host you're authorized to test, **parses** the XML, flags services worth a closer look, and writes a tidy **Markdown report** into `reports/`, ready to paste into a write-up.

> ⚠️ **Ethical use only.** Scan only systems you own or are explicitly authorized in writing to test. See [ethical-use.md](ethical-use.md).

![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![Deps](https://img.shields.io/badge/Runtime%20deps-stdlib%20only-green) ![Tests](https://img.shields.io/badge/tests-unittest-brightgreen) ![License](https://img.shields.io/badge/License-MIT-lightgrey)

## What it does

- Validates the target is **one** IP address or hostname (blocks ranges and command injection)
- Runs `nmap -sT -sV` with safe defaults (no exploit/brute-force scripts, no `-T5`)
- Parses Nmap XML into structured data (ports, services, versions)
- Adds **review hints** for cleartext protocols and sensitive exposed ports
- Writes a timestamped Markdown report into `reports/`
- `--from-xml` mode builds a report from an existing scan without re-scanning
- Standard library only, with unit tests

## How It Works

```
target ─▶ validate_target() ─▶ build_nmap_command() ─▶ run_nmap() ─▶ parse_nmap_xml() ─▶ generate_markdown() ─▶ reports/scan-<target>-<time>.md
```

| Module | Responsibility |
|---|---|
| `vapt_automation/target.py` | Input validation |
| `vapt_automation/scanner.py` | Builds and runs the Nmap command (no shell) |
| `vapt_automation/parser.py` | Nmap XML parsing |
| `vapt_automation/risk.py` | Review-hint heuristics |
| `vapt_automation/report.py` | Markdown report generation and saving |
| `vapt_automation/cli.py` | Command-line interface |

## Installation

```bash
# 1. Install Nmap (Debian/Ubuntu/Kali shown)
sudo apt update && sudo apt install -y nmap

# 2. Clone and enter the project
git clone https://github.com/hexharsh/vapt-automation-tool.git
cd vapt-automation-tool

# 3. (Optional) virtual environment and test dependencies
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Scan the top 1000 ports of your own lab VM (you will be asked to confirm authorization)
python3 vapt_scan.py <LAB_TARGET_IP>

# Specific ports, non-interactive confirmation
python3 vapt_scan.py <LAB_TARGET_IP> -p 21,22,80,445 --i-am-authorized

# Build a report from an existing Nmap XML file (no scanning)
python3 vapt_scan.py <LAB_TARGET_IP> --from-xml scan.xml

# Help
python3 vapt_scan.py --help
```

| Option | Description |
|---|---|
| `target` | Single IP or hostname you are authorized to test |
| `-p, --ports` | Ports, e.g. `22,80,443` or `1-1024` |
| `--top-ports N` | Scan N most common ports (default 1000) |
| `-T, --timing` | Nmap timing template 0–4 (default 3) |
| `-o, --output-dir` | Report directory (default `reports/`) |
| `--from-xml FILE` | Use existing Nmap XML instead of scanning |
| `--i-am-authorized` | Skip the authorization prompt |

## Sample Output

Generated from the synthetic test fixture (`192.0.2.10` is an RFC 5737 documentation address). Full file: [docs/sample-report.md](docs/sample-report.md).

```markdown
| Port | Protocol | State | Service | Version |
|---|---|---|---|---|
| 21 | tcp | open | ftp | vsftpd 3.0.3 |
| 22 | tcp | open | ssh | OpenSSH 8.2p1 |
| 80 | tcp | open | http | Apache httpd 2.4.41 (Ubuntu) |
| 445 | tcp | open | microsoft-ds | unknown |

### Review Hints
| Port | Level | Note |
|---|---|---|
| 21/tcp | Review | Cleartext file transfer; consider SFTP/FTPS. |
| 80/tcp | Review | Unencrypted HTTP; confirm whether HTTPS is enforced. |
| 445/tcp | Review | SMB exposed; verify patch level and restrict access. |
| 445/tcp | Info | Version not identified; verify manually. |
```

<!-- TODO: add docs/screenshot-cli-run.png (a run against your lab VM, IP blurred) and embed it here -->

## Running Tests

```bash
# Built-in unittest (no extra packages)
python3 -m unittest discover -s tests -v

# Or with pytest
pytest -q
```

Tests cover target validation (including injection attempts), command building safety, XML parsing, report generation, and the CLI in `--from-xml` mode. They never run a real scan.

## Limitations

- Scans **one host** at a time by design.
- TCP only (`-sT`); UDP scanning is not included.
- Review hints are simple heuristics, **not** vulnerability findings, and need manual validation.
- No CVE lookup; service versions must be checked against advisories manually.
- Requires Nmap installed locally; `-sV` accuracy depends on Nmap's fingerprint database.

## Ideas for next versions

- [ ] Optional HTTP security-header check for web ports
- [ ] CSV/JSON export for findings registers
- [ ] CVE enrichment from a local, offline dataset
- [ ] Parse Nessus/OpenVAS exports into the same report format

## Ethical-Use Notice

This project is for education and authorized security testing. Do not use it against systems you do not own or lack written permission to test. Generated reports are git-ignored by default so real scan data is not committed by accident.

## License

[MIT](LICENSE)
