# The SAST Scan Wrapper

A small Python tool that wraps [Bandit](https://bandit.readthedocs.io/) (a static analysis security tool for Python) and turns its raw JSON output into a clean, readable Markdown report sorted by severity, with the vulnerable code snippet and a reference link for each finding.

## Why this exists

Running a scanner is the easy part. The actual job of an AppSec (Application Security) engineer is making findings *usable*: prioritized by severity, readable by someone who didn't run the scan, and traceable back to the exact line of code. That's what this wrapper does.

## What it demonstrates

- Running and parsing output from a real SAST tool (Bandit) programmatically
- Turning raw tool output into a report a developer or reviewer can actually act on
- Mapping common static-analysis findings to OWASP Top 10 categories (see below)

## Includes a deliberate vulnerable sample app

`vulnerable_sample_app/app.py` is a small Flask app written specifically to contain known, common vulnerabilities, so the scanner has real issues to find. It is **not** meant to be run as a real service, it exists only as a scan target for this project. Each vulnerability is labeled with a comment explaining what it is.

| Vulnerability in sample app | Bandit finding | OWASP Top 10 category |
|---|---|---|
| String-formatted SQL query | `B608` hardcoded_sql_expressions | A03:2021 – Injection |
| `shell=True` subprocess call | `B602` subprocess_popen_with_shell_equals_true | A03:2021 – Injection |
| `eval()` on user input | `B307` blacklist (eval) | A03:2021 – Injection |
| `pickle.loads()` on request data | `B301` blacklist (pickle) | A08:2021 – Software and Data Integrity Failures |
| MD5 for password hashing | `B324` hashlib | A02:2021 – Cryptographic Failures |
| Hardcoded secrets | `B105` hardcoded_password_string | A07:2021 – Identification and Authentication Failures |
| `debug=True` / binds to `0.0.0.0` | `B201` / `B104` | A05:2021 – Security Misconfiguration |

## Usage

```bash
pip install bandit
python sast_scan.py vulnerable_sample_app -o report.md
```

This produces `report.md`: a summary (total findings, severity/confidence breakdown) followed by each finding with its file, line number, severity, the vulnerable code snippet, and a link to Bandit's documentation on that issue class.

You can run it against any Python codebase by pointing it at a different path:

```bash
python sast_scan.py /path/to/your/project -o report.md
```

## Example output

Check [`report.md`](report.md) in this repo for the full sample report generated against the vulnerable app I included (11 findings, 3 High / 4 Medium / 4 Low).

## Limitations / What I would add next

- A DAST companion (OWASP ZAP automation) to cover runtime findings this static scan can't catch
- Support for Semgrep as a second scanner, since different tools catch different issue classes
- CI integration (GitHub Actions) to run this automatically on every push and fail the build above a severity threshold

## Requirements

- Python 3.9+
- `bandit` (`pip install bandit`)
