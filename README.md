# Autonomous GitHub Security & Bug Auditor

A hybrid code-auditing web application that combines deterministic static analysis (**Regex + Bandit**) with **Gemini AI** triage and automated code-patch generation—backed by authenticated GitHub ingestion, timeout hardening, multi-model fallback, and a zero-downtime static fallback.

* **Live Dashboard (Streamlit):** https://app-security-auditor-5xstzm9lpfbs6heyjmnzsn.streamlit.app/
* **Live API (FastAPI on Render):** https://github-security-auditor.onrender.com
* **Interactive API Docs (Swagger):** https://github-security-auditor.onrender.com/docs
* **Source Repository:** https://github.com/Indigo2714/github-security-auditor

> **Note for reviewers:** The backend runs on Render's free tier, which typically spins down after ~15 minutes of inactivity. The first request after an idle period usually takes **30–60 seconds** to wake up; subsequent scans run normally.

---

## Screenshots

### Dashboard Overview & Security Score
![Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Side-by-Side Findings & AI-Suggested Fixes
![Findings and Suggested Fixes](docs/screenshots/findings-view.png)

### Graceful Zero-Downtime Fallback (Live Production Capture)
When Gemini AI experiences temporary high demand or times out, the pipeline automatically falls back to deterministic Regex & Bandit findings instead of returning an HTTP 500 error:

![Resilient Static Fallback Active](docs/screenshots/resilient-fallback.png)

---

## Why Hybrid (Static + AI)?

Pure static scanners catch known syntax patterns quickly, yet miss logic flaws (such as disabled JWT signature verification or subtle SSTI risks) and generate noisy false positives. Pure LLM reviewers can hallucinate issues or stall during API latency spikes.

This project fuses both layers in a **4-stage pipeline**:

```text
Public GitHub URL
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│  1. Streamlit Dashboard  (frontend/app.py)               │
│  Filters, wrapped diff cards, JSON & sorted MD exports,  │
│  cold-start retry UX (65s health / 150s audit timeout)   │
└─────────────┬────────────────────────────────────────────┘
              │ POST /audit
              ▼
┌──────────────────────────────────────────────────────────┐
│  2. FastAPI Backend  (backend/main.py)                   │
│  Input validation, CORS lockdown (ALLOWED_ORIGINS),      │
│  /health & /audit orchestration                          │
└─────────────┬────────────────────────────────────────────┘
              ▼
┌──────────────────────────────────────────────────────────┐
│  3. Fetch & Static Scan                                  │
│  github_fetcher.py: GitHub REST API (+ optional          │
│    GITHUB_TOKEN for 5,000 req/hr) & raw file download    │
│  static_scanner.py: Regex secret rules + Bandit checks   │
└─────────────┬────────────────────────────────────────────┘
              ▼
┌──────────────────────────────────────────────────────────┐
│  4. Gemini AI Triage & Patch Engine  (ai_auditor.py)     │
│  Structured Pydantic output + line-number injection      │
│  Primary:  gemini-3.5-flash-lite                         │
│  Fallback: gemini-4-hydrogen                             │
│  Last-resort: Deterministic static-only report           │
└──────────────────────────────────────────────────────────┘
```

---

## Sample Live Benchmarks

### Cross-Scenario Live Calibration

| Repository | Pipeline Mode | Files Scanned | Raw Static Alerts | Reported Issues | Security Score |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `we45/Vulnerable-Flask-App` | Hybrid (Static + Gemini AI) | 2 | 11 | 7 | **25 / 100** |
| `we45/Vulnerable-Flask-App` | Resilient Static Fallback (no AI) | 2 | 11 | 11 | **21 / 100** |
| `psf/requests` | Hybrid (Static + Gemini AI) | 2 | 5 | 5 | **90 / 100** |

### Vulnerable Target Breakdown (`we45/Vulnerable-Flask-App`)
* **Files Scanned:** `2` (`app/app.py`, `old-workflows/semgrep.yml`)
* **Raw Static Alerts:** `11` → triaged to **`7` actionable findings** (`5 static+ai`, `2 ai-only`)
* **Severity Breakdown (sample run):** `2 CRITICAL`, `4 HIGH`, `1 MEDIUM`
  * **`static+ai` catches:** SQL injection (`app/app.py:261`), unsafe `yaml.load()` (`app/app.py:329`), hardcoded Flask secret key (`app/app.py:28`), weak MD5 password hashing (`app/app.py:141`), and hardcoded default credentials (`app/app.py:63`).
  * **`ai-only` catches:** JWT decoded with `verify=False` (`app/app.py:97`) and Server-Side Template Injection in the 404 handler (`app/app.py:114`).

### Production Calibration Check (`psf/requests`)
* **Files Scanned:** `2` (with `Max Files to Scan` set to `2`)
* **Result:** **`90 / 100`** — recognized the `5` static `assert` warnings as low-severity dependency version checks wrapped in `try-except` blocks (only noting they are stripped when Python runs with `-O`), reporting **no critical or high-severity vulnerabilities**.

*(Exact severity labels, finding counts, and patch phrasing can vary slightly across LLM runs.)*

---

## Key Features & Engineering Highlights

* **Resilient AI Failover & Timeouts:** SDK retries are disabled and replaced with explicit budgets (`30s` per-call timeout, `85s` total AI budget). If `gemini-3.5-flash-lite` fails or times out, the engine switches to `gemini-4-hydrogen`, then degrades gracefully to a static-only report with a clear UI banner instead of crashing with HTTP 500.
* **Authenticated GitHub Ingestion & Rate-Limit Protection:** Supports an optional read-only `GITHUB_TOKEN` header (`Bearer`), raising the GitHub REST API limit from **60 req/hr** (shared cloud IP) to **5,000 req/hr**. Includes readable error messages for `401` (invalid/expired token), `404` (missing/private repo), `409` (empty repo), and `403`/`429` (rate limit with estimated reset wait from `X-RateLimit-Reset`), strict `github.com` hostname checks, boundary-safe directory filtering, and URL-encoded raw file downloads.
* **Cold-Start Friendly Frontend:** Automatically detects local vs. cloud backend URLs (`5s` single check locally vs. `65s` timeout with retry on `502`/`503`/`504` in the cloud), uses a `150s` audit timeout, displays clear wake-up status copy instead of local CLI commands, and aligns `Max Files to Scan` (`1`–`20`) with the backend limit.
* **Interactive Triage & Export:** Dynamic filters by severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) and detection source (`static+ai`, `ai-only`), wrapped side-by-side vulnerable/patched code cards, and **JSON** + severity-sorted **Markdown** report downloads.
* **Production Secret Hygiene:** `GEMINI_API_KEY` and `GITHUB_TOKEN` stay strictly server-side on Render; the Streamlit frontend only reads `BACKEND_URL` from `st.secrets`; production CORS is restricted to the deployed dashboard origin via `ALLOWED_ORIGINS`.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.14, FastAPI, Uvicorn, Pydantic |
| **Static Analysis** | Bandit, custom Regex rules |
| **AI Review & Patches** | Google GenAI SDK (`google-genai`), `gemini-3.5-flash-lite`, `gemini-4-hydrogen` |
| **Repo Ingestion** | GitHub REST API (`requests`, optional read-only `GITHUB_TOKEN`) |
| **Frontend Dashboard** | Streamlit |
| **Deployment** | Render (Backend API), Streamlit Community Cloud (Frontend) |

---

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Basic service status and links |
| `GET` | `/health` | Lightweight uptime probe used by Render and the dashboard |
| `POST` | `/audit` | Runs the full fetch → static → AI pipeline for a public GitHub repo |
| `GET` | `/docs` | Interactive OpenAPI / Swagger UI |

Example `POST /audit` payload:

```json
{
  "repo_url": "[https://github.com/we45/Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App)",
  "max_files": 10
}
```

*(Valid range for `max_files`: `1` to `20`.)*

---

## Configuration (Environment Variables & Secrets)

| Variable | Where Set | Required | Purpose |
| :--- | :--- | :---: | :--- |
| `GEMINI_API_KEY` | Backend (`.env` / Render) | Yes | Authenticates Gemini AI triage and patch generation |
| `GITHUB_TOKEN` | Backend (`.env` / Render) | Recommended on cloud | Read-only public-repo token; lifts GitHub API limit from 60 to 5,000 req/hr |
| `ALLOWED_ORIGINS` | Backend (`.env` / Render) | Optional (`*` locally) | Restricts CORS to the deployed Streamlit origin (no trailing slash) |
| `BACKEND_URL` | Frontend (`.env` / Streamlit `st.secrets`) | Optional | Defaults to `http://127.0.0.1:8000` locally; set to Render URL in production |

> Never commit `.env` or paste real keys/tokens into Streamlit Secrets, screenshots, or Git. Keep `GITHUB_TOKEN` strictly **public repositories (read-only)** with no write scopes.

---

## Run Locally

### 1. Clone & set up a virtual environment

```powershell
git clone [https://github.com/Indigo2714/github-security-auditor.git](https://github.com/Indigo2714/github-security-auditor.git)
cd github-security-auditor
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

*(On macOS/Linux, activate with `source venv/bin/activate`.)*

### 2. Configure environment variables

```powershell
Copy-Item .env.example .env
```

Open `.env` and add your `GEMINI_API_KEY`. Add a read-only `GITHUB_TOKEN` if you plan to run frequent scans. Keep `ALLOWED_ORIGINS=*` and `BACKEND_URL=http://127.0.0.1:8000` for local runs.

### 3. Start the backend and frontend (two terminals)

**Terminal 1 — FastAPI backend:**
```powershell
uvicorn backend.main:app --reload
```

**Terminal 2 — Streamlit dashboard:**
```powershell
streamlit run frontend/app.py
```

Open the local Streamlit URL printed in Terminal 2 and verify the backend via **Check Backend Status** in the sidebar.

---

## Project Structure

```text
github-security-auditor/
├── backend/
│   ├── ai_auditor.py        # Gemini triage, Pydantic schema, failover & static fallback
│   ├── github_fetcher.py    # Public GitHub REST API fetcher (+ GITHUB_TOKEN support)
│   ├── main.py              # FastAPI app, CORS config, /health & /audit routes
│   ├── requirements.txt     # Lean backend-only dependencies for Render
│   └── static_scanner.py    # Regex + Bandit static analysis runner
├── frontend/
│   └── app.py               # Streamlit dashboard, filters, exports & cold-start UX
├── docs/
│   └── screenshots/         # Dashboard images rendered in this README
├── .env.example             # Safe configuration template
├── requirements.txt         # Full local & Streamlit Cloud dependencies
└── README.md
```

---

## Author

Built by **Ashutosh Kumar** ([@Indigo2714](https://github.com/Indigo2714))