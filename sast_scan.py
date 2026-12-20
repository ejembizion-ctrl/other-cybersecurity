"""
sast_scan.py

This is a small wrapper around Bandit (a static analysis security tool for
Python) that turns its raw JSON output into a clean, readable Markdown
report. The point isn't to replace Bandit's own output - it's to make
findings easy to read, prioritize, and act on, which is the actual job
of an Application Security engineer reviewing scan results.

Usage:
    python sast_scan.py <path-to-code> [-o report.md]

Example:
    python sast_scan.py vulnerable_sample_app -o report.md

Requirements:
    pip install bandit
"""

import argparse
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNDEFINED": 3}


def run_bandit(target_path: str) -> dict:
    """Run Bandit against the target path and return its parsed JSON output."""
    cmd = ["bandit", "-r", target_path, "-f", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)

    # Bandit exits non-zero when it finds issues - that's expected, not a failure.
    if not result.stdout.strip():
        print("Bandit produced no output. Is bandit installed? (pip install bandit)", file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        sys.exit(1)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("Could not parse Bandit's output as JSON.", file=sys.stderr)
        print(result.stdout, file=sys.stderr)
        sys.exit(1)


def build_report(data: dict, target_path: str) -> str:
    """Turn Bandit's raw results into a human-readable Markdown report."""
    results = data.get("results", [])
    metrics = data.get("metrics", {}).get("_totals", {})

    # Sort findings: most severe first, then by file/line for readability.
    results_sorted = sorted(
        results,
        key=lambda r: (
            SEVERITY_ORDER.get(r.get("issue_severity", "UNDEFINED"), 3),
            r.get("filename", ""),
            r.get("line_number", 0),
        ),
    )

    severity_counts = Counter(r.get("issue_severity", "UNDEFINED") for r in results)
    confidence_counts = Counter(r.get("issue_confidence", "UNDEFINED") for r in results)

    lines = []
    lines.append(f"# SAST Scan Report")
    lines.append("")
    lines.append(f"**Target:** `{target_path}`  ")
    lines.append(f"**Scanner:** Bandit (Python static analysis)  ")
    lines.append(f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **Total findings:** {len(results)}")
    lines.append(f"- **Lines of code scanned:** {metrics.get('loc', 'n/a')}")
    lines.append(
        "- **By severity:** "
        + ", ".join(f"{sev}: {count}" for sev, count in sorted(
            severity_counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 3)
        ))
        if severity_counts
        else "- **By severity:** none"
    )
    lines.append(
        "- **By confidence:** "
        + ", ".join(f"{conf}: {count}" for conf, count in confidence_counts.items())
        if confidence_counts
        else "- **By confidence:** none"
    )
    lines.append("")

    if not results_sorted:
        lines.append("No issues found. 🎉")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")

    for i, finding in enumerate(results_sorted, start=1):
        severity = finding.get("issue_severity", "UNDEFINED")
        confidence = finding.get("issue_confidence", "UNDEFINED")
        test_name = finding.get("test_name", "unknown")
        test_id = finding.get("test_id", "unknown")
        filename = finding.get("filename", "unknown")
        line_number = finding.get("line_number", "?")
        issue_text = finding.get("issue_text", "").strip()
        code_snippet = finding.get("code", "").strip()
        more_info = finding.get("more_info", "")

        lines.append(f"### {i}. [{severity}] {test_name} ({test_id})")
        lines.append("")
        lines.append(f"- **File:** `{filename}:{line_number}`")
        lines.append(f"- **Confidence:** {confidence}")
        lines.append(f"- **Issue:** {issue_text}")
        if more_info:
            lines.append(f"- **Reference:** {more_info}")
        if code_snippet:
            lines.append("")
            lines.append("```python")
            lines.append(code_snippet)
            lines.append("```")
        lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Run Bandit and produce a readable Markdown report.")
    parser.add_argument("target", help="Path to the Python code to scan")
    parser.add_argument("-o", "--output", default="report.md", help="Output Markdown file (default: report.md)")
    args = parser.parse_args()

    data = run_bandit(args.target)
    report = build_report(data, args.target)

    with open(args.output, "w") as f:
        f.write(report)

    print(f"Report written to {args.output}")
    print(f"Findings: {len(data.get('results', []))}")


if __name__ == "__main__":
    main()
