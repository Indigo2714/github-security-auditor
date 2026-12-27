import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.ai_auditor import run_ai_audit
from backend.github_fetcher import fetch_repo_files
from backend.static_scanner import scan_files

app = FastAPI(
    title="Autonomous GitHub Security & Bug Auditor",
    description="Hybrid static-analysis (Regex + Bandit) and Gemini AI code auditing API.",
    version="1.0.0",
)

# Comma-separated origins in production (e.g. https://your-app.streamlit.app), or "*" locally
raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
allowed_origins = (
    ["*"]
    if raw_origins == "*"
    else [origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class AuditRequest(BaseModel):
    repo_url: str = Field(..., examples=["https://github.com/we45/Vulnerable-Flask-App"])
    max_files: int = Field(default=10, ge=1, le=20)


@app.get("/")
def root() -> dict:
    return {
        "service": "Autonomous GitHub Security & Bug Auditor",
        "status": "ok",
        "health": "/health",
        "docs": "/docs",
    }


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "Autonomous GitHub Security & Bug Auditor"}


@app.post("/audit")
def audit_repository(request: AuditRequest) -> dict:
    try:
        # 1. Fetch source code files from the public GitHub repository
        files = fetch_repo_files(request.repo_url, max_files=request.max_files)
        if not files:
            return {
                "repo_url": request.repo_url,
                "files_scanned": 0,
                "scanned_files": [],
                "raw_static_alerts": 0,
                "security_score": 100,
                "executive_summary": "No supported source code files were found in this repository.",
                "issues": [],
            }

        # 2. Run deterministic Regex + Bandit static analysis
        static_findings = scan_files(files)

        # 3. Run Gemini AI verification, logic bug review, and patch generation
        audit_report = run_ai_audit(files, static_findings)

        return {
            "repo_url": request.repo_url,
            "files_scanned": len(files),
            "scanned_files": [f["path"] for f in files],
            "raw_static_alerts": len(static_findings),
            **audit_report,
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit pipeline failed: {str(e)}")