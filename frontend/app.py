import json
import os
import time
from urllib.parse import urlparse

import requests
import streamlit as st


def get_default_backend_url() -> str:
    try:
        if "BACKEND_URL" in st.secrets:
            return str(st.secrets["BACKEND_URL"]).strip().rstrip("/")
    except Exception:
        pass
    return os.getenv("BACKEND_URL", "http://127.0.0.1:8000").strip().rstrip("/")


def is_local_url(url: str) -> bool:
    hostname = urlparse(url).hostname
    return hostname in {"127.0.0.1", "localhost", "::1"}


DEFAULT_BACKEND_URL = get_default_backend_url()

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
}

st.set_page_config(
    page_title="Autonomous GitHub Security & Bug Auditor",
    page_icon="🛡️",
    layout="wide",
)


def issue_sort_key(item: dict) -> tuple:
    return (
        SEVERITY_ORDER.get(str(item.get("severity", "")).upper(), 99),
        str(item.get("file", "")),
        int(item.get("line") or 0),
    )


def guess_language(filename: str) -> str | None:
    ext = os.path.splitext(filename.lower())[1]
    return {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".yml": "yaml",
        ".yaml": "yaml",
        ".json": "json",
        ".html": "html",
        ".css": "css",
        ".sh": "bash",
    }.get(ext, None)


def build_markdown_report(report: dict) -> str:
    lines = [
        "# Security Audit Report",
        "",
        f"- **Repository:** {report.get('repo_url', 'N/A')}",
        f"- **Security Score:** {report.get('security_score', 0)} / 100",
        f"- **Files Scanned:** {report.get('files_scanned', 0)}",
        f"- **Raw Static Alerts:** {report.get('raw_static_alerts', 0)}",
        "",
        "## Executive Summary",
        report.get("executive_summary", "No summary provided."),
        "",
        "## Findings",
        "",
    ]

    sorted_issues = sorted(report.get("issues", []), key=issue_sort_key)

    for idx, issue in enumerate(sorted_issues, start=1):
        file_path = issue.get("file", "unknown")
        line_no = issue.get("line")
        location = f"{file_path}:{line_no}" if line_no else file_path
        lang = guess_language(file_path) or ""

        lines.extend([
            f"### {idx}. [{issue.get('severity', 'UNKNOWN')}] {issue.get('title', 'Untitled Finding')}",
            f"- **Location:** `{location}`",
            f"- **Category:** {issue.get('category', 'N/A')}",
            f"- **Source:** `{issue.get('source', 'unknown')}`",
            f"- **Explanation:** {issue.get('explanation', '')}",
            "",
            "**Vulnerable Code:**",
            f"```{lang}",
            str(issue.get("vulnerable_code", "")),
            "```",
            "",
            "**Suggested Fix:**",
            f"```{lang}",
            str(issue.get("fixed_code", "")),
            "```",
            "",
        ])

    return "\n".join(lines)


def check_backend_health(backend_url: str) -> tuple[bool, str]:
    cleaned = backend_url.strip().rstrip("/")
    if not cleaned.startswith(("http://", "https://")):
        return False, "Backend URL must start with `http://` or `https://`."

    url = f"{cleaned}/health"
    local = is_local_url(cleaned)
    timeout = 5 if local else 65
    max_attempts = 1 if local else 2

    for attempt in range(max_attempts):
        try:
            resp = requests.get(url, timeout=timeout)
            if resp.status_code == 200:
                return True, "Backend online"
            if resp.status_code in (502, 503, 504) and attempt < max_attempts - 1:
                time.sleep(4)
                continue
            if resp.status_code in (502, 503, 504):
                return (
                    False,
                    f"Backend is still starting up (HTTP {resp.status_code}). "
                    "Wait a few seconds and try again.",
                )
            return False, f"Unexpected status {resp.status_code}"
        except requests.exceptions.Timeout:
            return (
                False,
                "Backend took too long to respond — it may still be waking up. "
                "Wait a moment and click Check Backend Status again.",
            )
        except requests.exceptions.RequestException:
            if local:
                return (
                    False,
                    "Local backend unreachable — start FastAPI with `uvicorn backend.main:app --reload`.",
                )
            return (
                False,
                "Could not reach the backend API. Verify the Backend URL and try again shortly.",
            )

    return False, "Could not reach the backend API."


# --- Sidebar ---
with st.sidebar:
    st.header("Configuration")
    backend_url = st.text_input(
        "FastAPI Backend URL",
        value=DEFAULT_BACKEND_URL,
        help="Pre-configured for the live API. Override only if testing against a custom or local backend.",
    ).strip().rstrip("/")

    max_files = st.slider(
        "Max Files to Scan",
        min_value=1,
        max_value=20,
        value=10,
        help="Limits API usage and scan time on larger repositories.",
    )

    if st.button("Check Backend Status"):
        spinner_msg = (
            "Checking local backend..."
            if is_local_url(backend_url)
            else "Contacting backend (free-tier servers may take ~30–60s to wake up after idle time)..."
        )
        with st.spinner(spinner_msg):
            ok, msg = check_backend_health(backend_url)
        if ok:
            st.success(msg)
        else:
            st.error(msg)

    st.divider()
    st.caption("Quick test repo:")
    st.code("https://github.com/we45/Vulnerable-Flask-App", language=None, wrap_lines=True)


# --- Header & Input Form ---
st.title("🛡️ Autonomous GitHub Security & Bug Auditor")
st.write(
    "Hybrid security auditor combining deterministic static analysis (**Regex & Bandit**) "
    "with **Gemini AI** triage, automated code patches, and zero-downtime fallback."
)

with st.form("audit_form"):
    repo_url = st.text_input(
        "Public GitHub Repository URL",
        placeholder="https://github.com/owner/repository",
    )
    submitted = st.form_submit_button("Run Security Audit", type="primary")

if submitted:
    cleaned_url = repo_url.strip()
    if not backend_url.startswith(("http://", "https://")):
        st.error("Backend URL in the sidebar must start with `http://` or `https://`.")
    elif not cleaned_url.startswith("https://github.com/"):
        st.warning("Enter a valid public GitHub URL starting with `https://github.com/`.")
    else:
        audit_spinner = (
            "Fetching files, running Regex & Bandit, and triaging with Gemini AI..."
            if is_local_url(backend_url)
            else "Running audit... (First request after idle time may take ~30–60s to wake the server.)"
        )
        with st.spinner(audit_spinner):
            try:
                response = requests.post(
                    f"{backend_url}/audit",
                    json={"repo_url": cleaned_url, "max_files": max_files},
                    timeout=150,
                )
                if response.status_code == 200:
                    st.session_state["audit_report"] = response.json()
                else:
                    try:
                        detail = response.json().get("detail", response.text)
                    except ValueError:
                        detail = response.text
                    st.error(f"Audit failed (HTTP {response.status_code}): {detail}")
            except requests.exceptions.ConnectionError:
                if is_local_url(backend_url):
                    st.error(
                        f"Could not connect to `{backend_url}`. Make sure FastAPI is running "
                        "(`uvicorn backend.main:app --reload`) in another terminal."
                    )
                else:
                    st.error(
                        "Could not reach the backend API right now. "
                        "Wait a moment and try again, or verify the Backend URL in the sidebar."
                    )
            except requests.exceptions.Timeout:
                st.error(
                    "Request timed out after 150 seconds. If the server was waking up from idle, "
                    "try running the audit again or lowering `Max Files to Scan`."
                )
            except requests.exceptions.RequestException as exc:
                st.error(f"Request error: {exc}")


# --- Results Dashboard ---
report = st.session_state.get("audit_report")

if report:
    st.divider()
    issues = report.get("issues", [])
    score = max(0, min(int(report.get("security_score", 0)), 100))

    # Top KPI Metrics
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Security Score", f"{score} / 100")
    col2.metric("Files Scanned", report.get("files_scanned", 0))
    col3.metric("Raw Static Alerts", report.get("raw_static_alerts", 0))
    col4.metric("Reported Issues", len(issues))

    st.progress(score / 100.0)

    # Executive Summary Banner
    summary = report.get("executive_summary", "No summary provided.")
    if "503" in summary or "fallback" in summary.lower() or "high demand" in summary.lower():
        st.info(f"**Resilient Static Fallback Active:** {summary}")
    elif score >= 80:
        st.success(f"**Executive Summary:** {summary}")
    elif score >= 50:
        st.warning(f"**Executive Summary:** {summary}")
    else:
        st.error(f"**Executive Summary:** {summary}")

    # Scanned Files List
    scanned_files = report.get("scanned_files", [])
    if scanned_files:
        with st.expander(f"Scanned Files ({len(scanned_files)})"):
            for path in scanned_files:
                st.code(path, language=None)

    # Download Buttons
    dl1, dl2 = st.columns(2)
    dl1.download_button(
        label="Download JSON Report",
        data=json.dumps(report, indent=2),
        file_name="audit_report.json",
        mime="application/json",
    )
    dl2.download_button(
        label="Download Markdown Report",
        data=build_markdown_report(report),
        file_name="audit_report.md",
        mime="text/markdown",
    )

    st.subheader("Vulnerability Findings & Suggested Fixes")

    if not issues:
        st.success("No vulnerabilities reported for the scanned files.")
    else:
        # Dynamic Filters
        available_severities = sorted(
            {str(item.get("severity", "UNKNOWN")).upper() for item in issues},
            key=lambda s: SEVERITY_ORDER.get(s, 99),
        )
        available_sources = sorted({str(item.get("source", "unknown")) for item in issues})

        f1, f2 = st.columns(2)
        selected_severities = f1.multiselect(
            "Filter by Severity",
            options=available_severities,
            default=available_severities,
        )
        selected_sources = f2.multiselect(
            "Filter by Detection Source",
            options=available_sources,
            default=available_sources,
        )

        filtered = [
            item for item in issues
            if str(item.get("severity", "UNKNOWN")).upper() in selected_severities
            and str(item.get("source", "unknown")) in selected_sources
        ]
        filtered.sort(key=issue_sort_key)

        st.caption(f"Showing {len(filtered)} of {len(issues)} findings")

        for item in filtered:
            severity = str(item.get("severity", "UNKNOWN")).upper()
            icon = SEVERITY_ICONS.get(severity, "⚪")
            file_path = str(item.get("file", "unknown"))
            line_no = item.get("line")
            location = f"{file_path}:{line_no}" if line_no else file_path
            title = str(item.get("title", "Untitled Finding"))
            source = str(item.get("source", "unknown"))
            category = str(item.get("category", "General"))
            lang = guess_language(file_path)

            header = f"{icon} [{severity}] {title} — `{location}` ({source})"
            with st.expander(header, expanded=(severity in ("CRITICAL", "HIGH"))):
                st.markdown(f"**Category:** {category} &nbsp;|&nbsp; **Source:** `{source}` &nbsp;|&nbsp; **Location:** `{location}`")
                st.write(item.get("explanation", ""))

                code_left, code_right = st.columns(2)
                with code_left:
                    st.markdown("**Vulnerable Code**")
                    st.code(str(item.get("vulnerable_code", "")), language=lang, wrap_lines=True)
                with code_right:
                    st.markdown("**Suggested Fix**")
                    st.code(str(item.get("fixed_code", "")), language=lang, wrap_lines=True)