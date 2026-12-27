# Autonomous GitHub Security & Bug Auditor

A hybrid code-auditing web application that combines deterministic static analysis (**Regex + Bandit**) with **Gemini AI** triage and automated code-patch generation—backed by timeout hardening, multi-model fallback, and a zero-downtime static fallback.

* **Live Dashboard (Streamlit):** https://app-security-auditor-5xstzm9lpfbs6heyjmnzsn.streamlit.app/
* **Live API (FastAPI on Render):** https://github-security-auditor.onrender.com
* **Interactive API Docs (Swagger):** https://github-security-auditor.onrender.com/docs

> **Note for reviewers:** The backend runs on Render's free tier, which typically spins down after 15 minutes of inactivity. The first request after an idle period usually takes **30–60 seconds** to wake up; subsequent scans run normally.

---

## Screenshots

### Dashboard Overview & Security Score
![Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Side-by-Side Findings & AI-Suggested Fixes
![Findings and Suggested Fixes](docs/screenshots/findings-view.png)

---

## Why Hybrid (Static + AI)?

Pure static scanners catch known syntax patterns quickly, yet miss logic flaws (like disabled JWT signature verification or subtle SSTI risks) and generate noisy false positives. Pure LLM reviewers can hallucinate issues or stall during API latency spikes.

This project fuses both layers in a **4-stage pipeline**:

```text
Public GitHub URL
       │
       ▼
┌───────────────────────────┐
│  1. Streamlit Dashboard   │  frontend/app.py
│  Filters, diff cards,     │  JSON & Markdown exports
│  cold-start retry UX      │
└─────────────┬─────────────┘
              │ POST /audit
              ▼
┌───────────────────────────┐
│  2. FastAPI Backend       │  backend/main.py
│  Validation, CORS,        │  /health & /audit routes
│  orchestration            │
└─────────────┬─────────────┘
              ▼
┌───────────────────────────┐
│  3. Fetch & Static Scan   │  github_fetcher.py + static_scanner.py
│  GitHub REST API +        │  Deterministic Regex & Bandit checks
│  line-number injection    │
└─────────────┬─────────────┘
              ▼
┌──────────────────────────────────────────────────────────┐
│  4. Gemini AI Triage & Patch Engine  (ai_auditor.py)     │
│  Structured Pydantic output                              │
│  Primary: gemini-3.5-flash-lite                          │
│  Fallback: gemini-4-hydrogen                             │
│  Last-resort: Deterministic static-only report           │
└──────────────────────────────────────────────────────────┘
```

---

## Sample Live Benchmark

Tested live against [`we45/Vulnerable-Flask-App`](https://github.com/we45/Vulnerable-Flask-App):

* **Files Scanned:** `2` (`app/app.py`, `old-workflows/semgrep.yml`)
* **Raw Static Alerts:** `11` → triaged to **`7` actionable findings** (`5 static+ai`, `2 ai-only`)
* **Security Score:** `25 / 100`
* **Severity Breakdown (sample run):** `2 CRITICAL`, `4 HIGH`, `1 MEDIUM`
  * **`static+ai` catches:** SQL injection (`app/app.py:261`), unsafe `yaml.load()` (`app/app.py:329`), hardcoded Flask secret key (`app/app.py:28`), weak MD5 password hashing (`app/app.py:141`), and hardcoded default credentials (`app/app.py:63`).
  * **`ai-only` catches:** JWT decoded with `verify=False` (`app/app.py:97`) and Server-Side Template Injection in the 404 handler (`app/app.py:114`).

*(Exact severity labels and patch phrasing can vary slightly across LLM runs.)*

---

## Key Features & Engineering Highlights

* **Resilient AI Failover & Timeouts:** Hidden SDK retries are disabled and replaced with explicit budgets (`30s` per-call timeout, `85s` total AI budget). If `gemini-3.5-flash-lite` fails or times out, the engine switches to `gemini-4-hydrogen`, then falls back gracefully to a static-only report instead of crashing with HTTP 500.
* **Cold-Start Friendly Frontend:** Detects cloud vs. local backend URLs automatically, uses a `65s` health-check timeout with retry on `502`/`503`/`504`, and displays wake-up guidance instead of local CLI instructions.
* **Interactive Triage & Export:** Dynamic filters by severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) and detection source (`static+ai`, `ai-only`), wrapped side-by-side vulnerable/patched code blocks, and severity-sorted **Markdown** + **JSON** report downloads.
* **Production Secret Hygiene:** `GEMINI_API_KEY` stays strictly server-side on Render; the Streamlit frontend only reads `BACKEND_URL` from `st.secrets`; production CORS is restricted via `ALLOWED_ORIGINS`.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.14, FastAPI, Uvicorn, Pydantic |
| **Static Analysis** | Bandit, custom Regex rules |
| **AI Review & Patches** | Google GenAI SDK (`google-genai`), `gemini-3.5-flash-lite`, `gemini-4-hydrogen` |
| **Repo Ingestion** | GitHub REST API (`requests`) |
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

Open `.env` and add your real `GEMINI_API_KEY`. Keep `ALLOWED_ORIGINS=*` and `BACKEND_URL=http://127.0.0.1:8000` for local runs.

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
│   ├── github_fetcher.py    # Public GitHub REST API source fetcher
│   ├── main.py              # FastAPI app, CORS config, /health & /audit routes
│   ├── requirements.txt     # Lean backend-only dependencies for Render
│   └── static_scanner.py    # Regex + Bandit static analysis runner
├── frontend/
│   └── app.py               # Streamlit dashboard, filters, reports & cold-start UX
├── docs/
│   └── screenshots/         # Dashboard images shown in this README
├── .env.example             # Safe configuration template
├── requirements.txt         # Full local & Streamlit Cloud dependencies
└── README.md
```

---

## Author

Built by **Ashutosh Kumar** ([@Indigo2714](https://github.com/Indigo2714))