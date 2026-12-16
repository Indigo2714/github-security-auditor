import json
import os
import time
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


def _build_static_fallback_report(static_findings: list[dict]) -> dict:
    """
    Graceful degradation: if Gemini is temporarily overloaded (503/429),
    return deterministic Regex + Bandit findings in the exact AuditReport schema
    instead of failing the request.
    """
    weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
    penalty = 0
    issues = []

    for f in static_findings:
        sev = f.get("severity", "MEDIUM").upper()
        penalty += weights.get(sev, 5)
        is_secret = f.get("source") == "regex"

        issues.append({
            "file": f["file"],
            "line": f["line"],
            "severity": sev,
            "category": "Hardcoded Secret" if is_secret else "Static Security Flaw",
            "source": f["source"],
            "title": f"{f['rule_id']}: {f['message'][:65]}",
            "explanation": (
                f"{f['message']} (Returned by deterministic static engine while "
                "Gemini AI experienced temporary high demand.)"
            ),
            "vulnerable_code": f.get("snippet", ""),
            "fixed_code": (
                "# Load sensitive credentials via os.getenv(...) instead of hardcoding."
                if is_secret
                else "# Replace unsafe call with parameterized queries or safe library equivalents."
            ),
        })

    score = max(5, 100 - penalty) if issues else 100
    return {
        "security_score": score,
        "executive_summary": (
            f"Gemini AI experienced temporary high demand (503). Returned {len(issues)} "
            "verified deterministic finding(s) from Regex & Bandit without downtime."
        ),
        "issues": issues,
    }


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

    candidate_models = ["gemini-4-hydrogen", "gemini-3.5-flash-lite"]
    last_error = None

    # Retry across models with short backoff to ride out brief 503 demand spikes
    for attempt in range(2):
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
                print(f"Attempt {attempt + 1} - {model_name} unavailable ({e}), retrying...")
                time.sleep(2 * (attempt + 1))

    # Graceful fallback for temporary overload (503 / 429) so the API stays 200 OK
    err_str = str(last_error)
    if any(code in err_str for code in ("503", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED")):
        print("All AI models temporarily overloaded; using deterministic static fallback.")
        return _build_static_fallback_report(static_findings)

    raise RuntimeError(f"Gemini audit failed: {last_error}")