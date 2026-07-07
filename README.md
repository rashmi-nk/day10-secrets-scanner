# Day 10 — Secrets Scanner for Git Repos

Scans files in a directory for hardcoded secrets — API keys, tokens,
passwords, and connection strings — using regex patterns. Reports
findings with file path, line number, risk grade, and remediation steps.

## Usage

```bash
# Scan current directory
python secrets_scanner.py --path .

# Scan a specific project
python secrets_scanner.py --path ~/myproject

# Only show HIGH and CRITICAL findings
python secrets_scanner.py --path . --severity HIGH

# CI/CD mode — exit code 1 if critical/high findings
python secrets_scanner.py --path . --exit-code
```

## Patterns detected

| Severity | Patterns |
|----------|---------|
| CRITICAL | AWS keys, GitHub tokens, Stripe secret keys, Google API keys, Anthropic/OpenAI keys, private key blocks, Slack tokens |
| HIGH | Generic API keys/tokens, database URLs with credentials, Basic auth in URLs, JWT tokens |
| MEDIUM | Hardcoded passwords, internal IPs, hardcoded usernames |
| LOW | Email addresses (possible PII) |

## Sample output

```
               Secrets Scan Report
         /path/to/sample_repo
────────────────────────────────────────────────────────────
  Risk grade   🔴 F  (score: 42)
  🔴 CRITICAL     3
  🟠 HIGH         2
  🟡 MEDIUM       1

  🔴 CRITICAL (3)
  [Anthropic API Key]
  File    config/settings.py:4
  Detail  Anthropic/Claude API key
  Line    API_KEY = "sk-ant-api03-abc123..."
```

## CI/CD integration

```yaml
# GitHub Actions
- name: Scan for secrets
  run: python secrets_scanner.py --path . --severity HIGH --exit-code
```

## Skills learned

- `@dataclass` — Python dataclasses for structured findings
- `re.compile()` with named patterns — building a pattern library
- `Path.rglob("*")` — recursive file discovery
- Risk scoring — weighted severity to produce a grade
- Skip logic — avoiding binary files, node_modules, .git
- `errors="replace"` — reading files with unknown encoding

## Files

| File | Purpose |
|------|---------|
| `secrets_scanner.py` | Main scanner |
| `sample_repo/` | Test repo with intentional secrets |
| `secrets_report.csv` | Auto-generated findings report |
