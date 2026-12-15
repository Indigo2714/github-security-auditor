import json
import os
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel

# Load GEMINI_API_KEY from your local .env file
load_dotenv()


# Strict JSON schemas so Gemini returns predictable fields for our API & UI
class CodeIssue(BaseModel):
    file: str
    line: int
    severity: str
    category: str
    source: str
    title: str
    explanation: str
    vulnerable_code: str
    fixed_code: str


class AuditReport(BaseModel):
    security_score: int
    executive_summary: str
    issues: list[CodeIssue]


def _format_files_with_line_numbers(files: list[dict]) -> str:
    """Formats repository files with explicit line numbers for accurate citations."""
    sections = []
    for f in files:
        numbered_lines = "\n".join(
            f"{idx}: {line}"
            for idx, line in enumerate(f["content"].splitlines(), start=1)
        )
        sections.append(f"=== FILE: {f['path']} ===\n{numbered_lines}")
    return "\n\n".join(sections)


def run_ai_audit(files: list[dict], static_findings: list[dict]) -> dict:
    """
    Sends source code and deterministic scanner alerts to Gemini to:
    1. Deduplicate and verify static findings
    2. Catch deeper logic, auth, and validation bugs
    3. Generate drop-in code patches
    """
    if not os.getenv("GEMINI_API_KEY"):
        raise ValueError("GEMINI_API_KEY is missing. Verify your .env file in the project root.")

    if not files:
        return {
            "security_score": 100,
            "executive_summary": "No source code files were provided for auditing.",
            "issues": [],
        }

    client = genai.Client()
    formatted_code = _format_files_with_line_numbers(files)
    static_json = json.dumps(static_findings, indent=2)

    prompt = f"""
You are a senior application security engineer performing a code audit.

You are given:
1. Repository source files (with line numbers).
2. Deterministic alerts already caught by Regex and Bandit static scanners.

Your tasks:
- Verify and merge duplicate alerts (for example, if both Regex and Bandit flagged the exact same line, combine them into one clear issue with source="static+ai").
- Filter out obvious false positives from static tools if the code is actually safe.
- Inspect the code for deeper vulnerabilities static rules miss (SQL/command injection, broken authentication, missing authorization checks, insecure deserialization, race conditions, or unhandled edge-case bugs) and label those with source="ai-only".
- For every real issue, provide the exact `vulnerable_code` snippet and a clean, working `fixed_code` replacement.
- Assign `severity` strictly as one of: CRITICAL, HIGH, MEDIUM, or LOW.
- Calculate an overall `security_score` from 0 (critically compromised) to 100 (clean and secure).

=== STATIC SCANNER ALERTS ===
{static_json}

=== SOURCE CODE ===
{formatted_code}
"""

    # Primary general-purpose model with free-tier access, plus a fast fallback
    candidate_models = ["gemini-4-hydrogen", "gemini-3.5-flash-lite"]
    last_error = None

    for model_name in candidate_models:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=AuditReport,
                ),
            )
            if response.parsed is not None:
                return response.parsed.model_dump()
            return json.loads(response.text)
        except Exception as e:
            last_error = e
            print(f"Model {model_name} unavailable ({e}), trying fallback...")

    raise RuntimeError(f"All Gemini models failed during audit: {last_error}")


# Standalone test using intentional dummy vulnerabilities + Day 3 static scanner
if __name__ == "__main__":
    from backend.static_scanner import scan_files

    fake_key = "AIzaSy" + "DummyTestKey123456789012345678901"
    sample_code = f'''import sqlite3
import subprocess

API_KEY = "{fake_key}"

def get_user_by_email(db_path, email):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    query = f"SELECT id, username FROM users WHERE email = '{{email}}'"
    cursor.execute(query)
    return cursor.fetchone()

def ping_host(host):
    subprocess.Popen(f"ping -c 1 {{host}}", shell=True)
'''

    test_files = [{"path": "user_service.py", "content": sample_code}]
    print("[1/2] Running deterministic static scanner...")
    static_alerts = scan_files(test_files)
    print(f"      Static scanner caught {len(static_alerts)} raw alert(s).")

    print("[2/2] Running Gemini AI review & patch generation...")
    report = run_ai_audit(test_files, static_alerts)

    print(f"\nSecurity Score: {report['security_score']}/100")
    print(f"Summary: {report['executive_summary']}\n")

    for idx, issue in enumerate(report["issues"], start=1):
        print(f"{idx}. [{issue['severity']}] {issue['title']} ({issue['file']}:{issue['line']}) [{issue['source']}]")
        print(f"   Why: {issue['explanation']}")
        print(f"   Fix:\n{issue['fixed_code']}\n")