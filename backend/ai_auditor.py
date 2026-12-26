import json
import os
import time
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel

# Load GEMINI_API_KEY from your local .env file
load_dotenv()

# Timeout and retry budget so 503 spikes fall back cleanly before Streamlit's 120s limit
PER_CALL_TIMEOUT_MS = 30_000  # 30 seconds per model request
PER_CALL_TIMEOUT_SEC = PER_CALL_TIMEOUT_MS / 1000
MAX_TOTAL_AI_SECONDS = 85     # Overall budget for all AI attempts
RETRY_SLEEP_SECONDS = 2       # Brief pause between full retry rounds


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


def _is_auth_error(exc: Exception) -> bool:
    """Returns True for configuration/auth errors where retrying won't help."""
    err_upper = str(exc).upper()
    return any(
        token in err_upper
        for token in ("401", "403", "API_KEY_INVALID", "PERMISSION_DENIED")
    )


def _is_transient_error(exc: Exception) -> bool:
    """Returns True for temporary overload, quota, network, or timeout errors."""
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    err_upper = str(exc).upper()
    return any(
        token in err_upper
        for token in (
            "503",
            "429",
            "504",
            "500",
            "UNAVAILABLE",
            "RESOURCE_EXHAUSTED",
            "DEADLINE_EXCEEDED",
            "TIMEOUT",
            "TIMED OUT",
            "OVERLOADED",
        )
    )


def _build_static_fallback_report(
    static_findings: list[dict],
    reason: str = "temporary high demand or timeout",
) -> dict:
    """
    Graceful degradation: if Gemini is temporarily overloaded (503/429) or times out,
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
                f"Gemini AI experienced {reason}.)"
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
            f"Gemini AI experienced {reason}. Returned {len(issues)} "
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

    # Disable hidden SDK retries (attempts=1) and enforce a 30s per-request timeout
    # so our loop below cleanly controls fallback timing.
    client = genai.Client(
        http_options=types.HttpOptions(
            timeout=PER_CALL_TIMEOUT_MS,
            retry_options=types.HttpRetryOptions(attempts=1),
        )
    )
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

    candidate_models = ["gemini-3.5-flash-lite", "gemini-4-hydrogen"]
    start_time = time.monotonic()
    deadline = start_time + MAX_TOTAL_AI_SECONDS
    last_error = None
    saw_transient_error = False

    # Try each model quickly with a bounded overall wall-clock budget
    for attempt in range(2):
        for model_name in candidate_models:
            remaining = deadline - time.monotonic()
            if remaining < PER_CALL_TIMEOUT_SEC:
                elapsed = time.monotonic() - start_time
                print(
                    f"[{elapsed:.1f}s] AI time budget nearly reached "
                    f"({remaining:.1f}s left); switching to static fallback."
                )
                return _build_static_fallback_report(static_findings)

            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=AuditReport,
                    ),
                )
                elapsed = time.monotonic() - start_time
                if response.parsed is not None:
                    print(f"[{elapsed:.1f}s] Audit succeeded with {model_name}.")
                    return response.parsed.model_dump()
                if not response.text:
                    raise ValueError(f"{model_name} returned an empty response.")
                print(f"[{elapsed:.1f}s] Audit succeeded with {model_name} (JSON text).")
                return json.loads(response.text)
            except Exception as e:
                last_error = e
                elapsed = time.monotonic() - start_time

                # Fail fast on invalid API keys or permission issues
                if _is_auth_error(e):
                    raise RuntimeError(f"Gemini authentication failed: {e}") from e

                if _is_transient_error(e):
                    saw_transient_error = True

                print(f"[{elapsed:.1f}s] Attempt {attempt + 1} - {model_name} failed ({e}).")

        # Only pause before a second full round if enough budget remains
        if attempt == 0 and (deadline - time.monotonic()) >= (PER_CALL_TIMEOUT_SEC + RETRY_SLEEP_SECONDS):
            time.sleep(RETRY_SLEEP_SECONDS)

    # Graceful fallback for temporary overload (503/429), 500/504, or timeouts
    if saw_transient_error:
        print("All AI models temporarily unavailable or timed out; using deterministic static fallback.")
        return _build_static_fallback_report(static_findings)

    raise RuntimeError(f"Gemini audit failed: {last_error}")