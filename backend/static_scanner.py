import json
import os
import re
import subprocess
import sys
import tempfile

# Regex patterns for common hardcoded secrets (works across all file types)
SECRET_PATTERNS = [
    (
        "HARDCODED_GOOGLE_API_KEY",
        "CRITICAL",
        re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "Possible hardcoded Google / Gemini API key detected.",
    ),
    (
        "HARDCODED_AWS_ACCESS_KEY",
        "CRITICAL",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "Possible hardcoded AWS Access Key ID detected.",
    ),
    (
        "HARDCODED_GITHUB_TOKEN",
        "CRITICAL",
        re.compile(r"ghp_[0-9A-Za-z]{36}"),
        "Possible hardcoded GitHub Personal Access Token detected.",
    ),
    (
        "PRIVATE_KEY_BLOCK",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Hardcoded private cryptographic key detected.",
    ),
    (
        "HARDCODED_PASSWORD_OR_SECRET",
        "HIGH",
        re.compile(
            r"""(?i)\b[a-z0-9_]*(?:password|passwd|pwd|secret|api_key|apikey|access_token)[a-z0-9_]*\b\s*[:=]\s*["']([^"']{6,})["']"""
        ),
        "Possible hardcoded password or secret string assigned directly in code.",
     ),
]


def scan_secrets_regex(file_path: str, content: str) -> list[dict]:
    """Scans a single file line-by-line for hardcoded secrets using Regex."""
    findings = []
    lines = content.splitlines()

    for line_num, line_text in enumerate(lines, start=1):
        for rule_id, severity, pattern, message in SECRET_PATTERNS:
            if pattern.search(line_text):
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "severity": severity,
                    "source": "regex",
                    "rule_id": rule_id,
                    "message": message,
                    "snippet": line_text.strip()[:120],
                })
                break

    return findings


def scan_python_bandit(file_path: str, content: str) -> list[dict]:
    """Runs Bandit static security analysis on a Python file without executing it."""
    if not file_path.endswith(".py"):
        return []

    findings = []
    tmp_path = None

    try:
        # Write code to a temporary file and close it so Windows allows Bandit to read it
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        result = subprocess.run(
            [sys.executable, "-m", "bandit", "-f", "json", "-q", tmp_path],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if result.stdout.strip():
            data = json.loads(result.stdout)
            for issue in data.get("results", []):
                findings.append({
                    "file": file_path,
                    "line": issue.get("line_number", 0),
                    "severity": issue.get("issue_severity", "MEDIUM").upper(),
                    "source": "bandit",
                    "rule_id": issue.get("test_id", "BANDIT"),
                    "message": issue.get("issue_text", "Security issue flagged by Bandit."),
                    "snippet": issue.get("code", "").strip()[:120],
                })
    except Exception as e:
        print(f"Bandit scan skipped for {file_path}: {e}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)

    return findings


def scan_files(files: list[dict]) -> list[dict]:
    """Runs both Regex and Bandit scanners across all fetched repository files."""
    all_findings = []
    for f in files:
        path = f["path"]
        content = f["content"]
        all_findings.extend(scan_secrets_regex(path, content))
        all_findings.extend(scan_python_bandit(path, content))
    return all_findings


# Quick standalone test using intentional dummy vulnerabilities
if __name__ == "__main__":
    # Split dummy key so GitHub's own secret scanner doesn't block our commit
    fake_key = "AIzaSy" + "DummyTestKey123456789012345678901"

    sample_vulnerable_code = f'''
import subprocess
import sqlite3

API_KEY = "{fake_key}"
DB_PASSWORD = "super_secret_password123"

def run_user_command(cmd):
    subprocess.Popen(cmd, shell=True)

def dangerous_calc(user_input):
    return eval(user_input)
'''

    test_files = [{"path": "demo_buggy_app.py", "content": sample_vulnerable_code}]
    results = scan_files(test_files)

    print(f"\nFound {len(results)} issue(s):\n")
    for r in results:
        print(f"[{r['severity']}] ({r['source']} | {r['rule_id']}) {r['file']}:{r['line']}")
        print(f"  -> {r['message']}")