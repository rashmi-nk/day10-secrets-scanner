#!/usr/bin/env python3
"""
Day 10: Secrets Scanner for Git Repos
=======================================
Scans files in a directory for hardcoded secrets — API keys,
tokens, passwords, connection strings — using regex patterns.
Reports findings with file path, line number, and risk level.

Usage:
    python secrets_scanner.py --path .
    python secrets_scanner.py --path ~/myproject
    python secrets_scanner.py --path . --severity high
    python secrets_scanner.py --path . --output report.csv
"""

import argparse
import csv
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime


# ── secret patterns ───────────────────────────────────────────────────────────
# Each pattern: (name, regex, severity, description)
SECRET_PATTERNS = [
    # ── Critical ──────────────────────────────────────────────────────────────
    ("AWS Access Key",
     re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
     "CRITICAL",
     "AWS access key ID"),

    ("AWS Secret Key",
     re.compile(r'(?i)aws.{0,20}secret.{0,20}["\']([A-Za-z0-9/+=]{40})["\']'),
     "CRITICAL",
     "AWS secret access key"),

    ("Private Key Block",
     re.compile(r'-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
     "CRITICAL",
     "Private key material"),

    ("GitHub Token",
     re.compile(r'\bghp_[A-Za-z0-9]{36}\b|\bgho_[A-Za-z0-9]{36}\b|\bghs_[A-Za-z0-9]{36}\b|\bghr_[A-Za-z0-9]{36}\b'),
     "CRITICAL",
     "GitHub personal access token"),

    ("Slack Token",
     re.compile(r'\bxox[baprs]-[0-9A-Za-z\-]{10,}\b'),
     "CRITICAL",
     "Slack API token"),

    ("Stripe Secret Key",
     re.compile(r'\bsk_(live|test)_[A-Za-z0-9]{24,}\b'),
     "CRITICAL",
     "Stripe secret API key"),

    ("Stripe Publishable Key",
     re.compile(r'\bpk_(live|test)_[A-Za-z0-9]{24,}\b'),
     "HIGH",
     "Stripe publishable key"),

    ("Google API Key",
     re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
     "CRITICAL",
     "Google API key"),

    ("Anthropic API Key",
     re.compile(r'\bsk-ant-[A-Za-z0-9\-_]{40,}\b'),
     "CRITICAL",
     "Anthropic/Claude API key"),

    ("OpenAI API Key",
     re.compile(r'\bsk-[A-Za-z0-9]{48}\b'),
     "CRITICAL",
     "OpenAI API key"),

    # ── High ──────────────────────────────────────────────────────────────────
    ("Generic API Key",
     re.compile(r'(?i)(api_key|apikey|api-key)\s*[=:]\s*["\']([A-Za-z0-9\-_]{20,})["\']'),
     "HIGH",
     "Generic API key assignment"),

    ("Generic Token",
     re.compile(r'(?i)(token|access_token|auth_token|secret_token)\s*[=:]\s*["\']([A-Za-z0-9\-_.]{20,})["\']'),
     "HIGH",
     "Generic token assignment"),

    ("Generic Secret",
     re.compile(r'(?i)(secret|client_secret|app_secret)\s*[=:]\s*["\']([A-Za-z0-9\-_!@#$%^&*]{8,})["\']'),
     "HIGH",
     "Generic secret assignment"),

    ("Database URL",
     re.compile(r'(?i)(postgres|mysql|mongodb|redis|mssql):\/\/[^:]+:[^@\s]+@[^\s\'"]+'),
     "HIGH",
     "Database connection string with credentials"),

    ("Basic Auth in URL",
     re.compile(r'https?:\/\/[A-Za-z0-9\-_.]+:[A-Za-z0-9\-_.!@#$%^&*]+@'),
     "HIGH",
     "Credentials embedded in URL"),

    ("JWT Token",
     re.compile(r'\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b'),
     "HIGH",
     "JSON Web Token"),

    ("SSH Private Key",
     re.compile(r'(?i)ssh-rsa\s+AAAA[A-Za-z0-9+/]{100,}'),
     "HIGH",
     "SSH RSA public key (paired with private)"),

    # ── Medium ────────────────────────────────────────────────────────────────
    ("Password in Config",
     re.compile(r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,})["\']'),
     "MEDIUM",
     "Hardcoded password"),

    ("IP Address with Port",
     re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?):\d{2,5}\b'),
     "MEDIUM",
     "Internal IP address with port"),

    ("Hardcoded Username",
     re.compile(r'(?i)(username|user_name|db_user)\s*[=:]\s*["\']([A-Za-z0-9_]{3,})["\']'),
     "MEDIUM",
     "Hardcoded username"),

    ("Email Address",
     re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'),
     "LOW",
     "Email address (may be PII)"),
]

# ── files to skip ─────────────────────────────────────────────────────────────
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__",
    ".venv", "venv", "env", ".env", "dist", "build",
    ".pytest_cache", ".mypy_cache", "coverage",
}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".tar",
    ".gz", ".pdf", ".lock", ".sum", ".min.js", ".min.css",
}

SKIP_FILES = {
    "package-lock.json", "yarn.lock", "Pipfile.lock",
    "poetry.lock", "go.sum",
}

# Files that commonly contain secrets — extra scrutiny
HIGH_RISK_FILES = {
    ".env", ".env.local", ".env.production", ".env.staging",
    "secrets.yaml", "secrets.yml", "credentials", "credentials.json",
    ".aws/credentials", "config.json", "settings.py",
}


# ── data model ────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    file:        str
    line_num:    int
    line_text:   str
    pattern_name: str
    severity:    str
    description: str

    def masked_line(self) -> str:
        """Return the line with the match partially masked."""
        text = self.line_text.strip()
        if len(text) > 120:
            text = text[:117] + "…"
        return text


# ── scanner ───────────────────────────────────────────────────────────────────

def should_skip(path: Path) -> bool:
    """Return True if this file should be skipped."""
    # Skip hidden directories and known noise dirs
    for part in path.parts:
        if part in SKIP_DIRS:
            return True

    # Skip by extension
    suffix = path.suffix.lower()
    if suffix in SKIP_EXTENSIONS:
        return True

    # Skip by filename
    if path.name in SKIP_FILES:
        return True

    return False


def scan_file(file_path: Path) -> list[Finding]:
    """Scan a single file for secret patterns. Returns list of findings."""
    findings = []

    try:
        content = file_path.read_text(errors="replace")
    except (PermissionError, IsADirectoryError, OSError):
        return findings

    # Check if this is a high-risk file
    is_high_risk = file_path.name in HIGH_RISK_FILES or \
                   any(file_path.name.startswith(h) for h in [".env"])

    for line_num, line in enumerate(content.splitlines(), start=1):
        # Skip comment lines (reduce false positives)
        stripped = line.strip()
        if stripped.startswith(("#", "//", "/*", "*", "<!--")):
            # Still scan high-risk files even if commented
            if not is_high_risk:
                continue

        for name, pattern, severity, description in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    file=str(file_path),
                    line_num=line_num,
                    line_text=line,
                    pattern_name=name,
                    severity=severity,
                    description=description,
                ))
                break  # one finding per line — avoid duplicate alerts

    return findings


def scan_directory(root: Path, min_severity: str = "LOW") -> list[Finding]:
    """
    Recursively scan all files under root.
    Returns findings filtered to min_severity and above.
    """
    severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_level = severity_order.get(min_severity.upper(), 0)

    all_findings = []
    file_count   = 0
    skip_count   = 0

    print(f"  Scanning {root} …")

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue

        if should_skip(file_path):
            skip_count += 1
            continue

        file_count += 1
        findings = scan_file(file_path)

        # Filter by severity
        filtered = [
            f for f in findings
            if severity_order.get(f.severity, 0) >= min_level
        ]
        all_findings.extend(filtered)

    print(f"  Scanned {file_count:,} files · skipped {skip_count:,} · "
          f"found {len(all_findings)} finding(s).")

    return all_findings


# ── risk scoring ──────────────────────────────────────────────────────────────

def risk_score(findings: list[Finding]) -> dict:
    """Compute an overall risk score and breakdown."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    # Weighted score: CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1
    score = (counts["CRITICAL"] * 10 +
             counts["HIGH"] * 5 +
             counts["MEDIUM"] * 2 +
             counts["LOW"] * 1)

    if score == 0:       grade = "A"
    elif score <= 5:     grade = "B"
    elif score <= 15:    grade = "C"
    elif score <= 30:    grade = "D"
    else:                grade = "F"

    return {"counts": counts, "score": score, "grade": grade}


# ── display ───────────────────────────────────────────────────────────────────

SEVERITY_ICON = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}

GRADE_ICON = {"A": "✅", "B": "🟢", "C": "🟡", "D": "🟠", "F": "🔴"}


def print_report(findings: list[Finding], root: str, risk: dict) -> None:
    """Print a formatted security report to the terminal."""
    width = 68
    sep   = "─" * width

    print(f"\n{'Secrets Scan Report':^{width}}")
    print(f"{root}".center(width))
    print(sep)

    # Risk summary
    grade = risk["grade"]
    score = risk["score"]
    print(f"  Risk grade   {GRADE_ICON.get(grade, '')} {grade}  (score: {score})")
    print(f"  🔴 CRITICAL  {risk['counts']['CRITICAL']:>4}")
    print(f"  🟠 HIGH      {risk['counts']['HIGH']:>4}")
    print(f"  🟡 MEDIUM    {risk['counts']['MEDIUM']:>4}")
    print(f"  🔵 LOW       {risk['counts']['LOW']:>4}")
    print(sep)

    if not findings:
        print("\n  ✅ No secrets found. Repo looks clean.\n")
        return

    # Group findings by severity
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        group = [f for f in findings if f.severity == severity]
        if not group:
            continue

        icon = SEVERITY_ICON[severity]
        print(f"\n  {icon} {severity} ({len(group)})")
        print(f"  {'─'*64}")

        for finding in group:
            # Shorten file path relative to cwd
            try:
                rel = Path(finding.file).relative_to(Path.cwd())
            except ValueError:
                rel = Path(finding.file)

            print(f"\n  [{finding.pattern_name}]")
            print(f"  File    {rel}:{finding.line_num}")
            print(f"  Detail  {finding.description}")

            # Show masked line (truncated)
            line_preview = finding.masked_line()
            if len(line_preview) > 80:
                line_preview = line_preview[:77] + "…"
            print(f"  Line    {line_preview}")

    print()

    # Recommendations
    if risk["counts"]["CRITICAL"] > 0:
        print(f"  ⚠  CRITICAL findings detected — take immediate action:")
        print(f"     1. Rotate / revoke any exposed credentials NOW")
        print(f"     2. Remove secrets from code and use env variables")
        print(f"     3. Add .env to .gitignore before next commit")
        print(f"     4. Check git history: git log -p | grep -i 'secret'")
        print()


def save_csv(findings: list[Finding], output: str, root: str) -> None:
    """Save findings to CSV."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fieldnames = [
        "timestamp", "root", "file", "line_num",
        "severity", "pattern_name", "description", "line_preview",
    ]
    rows = [{
        "timestamp":    ts,
        "root":         root,
        "file":         f.file,
        "line_num":     f.line_num,
        "severity":     f.severity,
        "pattern_name": f.pattern_name,
        "description":  f.description,
        "line_preview": f.masked_line()[:100],
    } for f in findings]

    with open(output, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Report saved → {output}")


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Scan a directory for hardcoded secrets and credentials."
    )
    parser.add_argument("--path",     default=".",
                        help="Directory to scan (default: current directory)")
    parser.add_argument("--severity", default="LOW",
                        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        help="Minimum severity to report (default: LOW)")
    parser.add_argument("--output",   default="secrets_report.csv",
                        help="CSV output file (default: secrets_report.csv)")
    parser.add_argument("--no-csv",   action="store_true")
    parser.add_argument("--exit-code", action="store_true",
                        help="Exit with code 1 if any findings (for CI/CD use)")
    args = parser.parse_args()

    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        print(f"[ERROR] Path not found: {root}")
        sys.exit(1)

    findings = scan_directory(root, min_severity=args.severity)
    risk     = risk_score(findings)

    print_report(findings, str(root), risk)

    if not args.no_csv:
        save_csv(findings, args.output, str(root))

    # CI/CD gate — exit 1 if any findings above LOW
    if args.exit_code and any(
        f.severity in ("CRITICAL", "HIGH") for f in findings
    ):
        sys.exit(1)


if __name__ == "__main__":
    main()
