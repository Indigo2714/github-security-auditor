import os
import time
from urllib.parse import quote, urlparse

import requests

ALLOWED_EXTENSIONS = (".py", ".js", ".ts", ".jsx", ".tsx", ".sql", ".env", ".yml", ".yaml")
IGNORED_DIRS = (
    "node_modules/",
    "venv/",
    ".venv/",
    "__pycache__/",
    "dist/",
    "build/",
    "tests/",
    ".github/",
    "docs/",
)


def parse_github_url(repo_url: str) -> tuple[str, str]:
    """Extracts (owner, repo_name) from a standard GitHub URL."""
    cleaned = repo_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]

    parsed = urlparse(cleaned)
    if parsed.hostname and parsed.hostname.lower() not in {"github.com", "www.github.com"}:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com/owner/repo")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com/owner/repo")

    return parts[0], parts[1]


def build_github_headers() -> tuple[dict[str, str], bool]:
    """Builds GitHub REST API headers and reports whether a token is attached."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "github-security-auditor",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, bool(token)


def raise_for_github_error(resp: requests.Response, has_token: bool, context: str) -> None:
    """Raises clear, readable errors for common GitHub API failures."""
    if resp.status_code == 200:
        return

    if resp.status_code == 404:
        raise ValueError(
            "Repository or branch not found. Make sure the URL is correct and the repo is public."
        )

    if resp.status_code == 409:
        raise ValueError("This GitHub repository appears to be empty (no commits yet).")

    if resp.status_code == 401:
        raise RuntimeError(
            "GitHub API authentication failed (HTTP 401). "
            "Check that GITHUB_TOKEN is valid and not expired."
        )

    if resp.status_code in (403, 429):
        remaining = resp.headers.get("X-RateLimit-Remaining")
        is_rate_limit = (
            remaining == "0"
            or resp.status_code == 429
            or "rate limit" in resp.text.lower()
        )
        if is_rate_limit:
            reset_hint = ""
            reset_raw = resp.headers.get("X-RateLimit-Reset")
            if reset_raw and reset_raw.isdigit():
                wait_seconds = max(0, int(reset_raw) - int(time.time()))
                wait_minutes = max(1, (wait_seconds + 59) // 60)
                reset_hint = f" Quota resets in about {wait_minutes} minute(s)."

            if has_token:
                raise RuntimeError(
                    f"GitHub API rate limit exceeded while {context}.{reset_hint}"
                )
            raise RuntimeError(
                f"GitHub API rate limit exceeded (unauthenticated shared IP limit) while {context}."
                f"{reset_hint} Add a read-only GITHUB_TOKEN on the backend to raise the limit to 5,000 req/hr."
            )

    resp.raise_for_status()


def fetch_repo_files(repo_url: str, max_files: int = 10, max_size_bytes: int = 50_000) -> list[dict]:
    """Fetches up to `max_files` code files from a public GitHub repository."""
    owner, repo = parse_github_url(repo_url)
    headers, has_token = build_github_headers()

    # 1. Find the default branch (main or master)
    repo_api_url = f"https://api.github.com/repos/{owner}/{repo}"
    repo_resp = requests.get(repo_api_url, headers=headers, timeout=15)
    raise_for_github_error(repo_resp, has_token, context="fetching repository metadata")

    default_branch = repo_resp.json().get("default_branch", "main")

    # 2. Fetch the full file tree in one API call
    tree_api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
    tree_resp = requests.get(tree_api_url, headers=headers, timeout=15)
    raise_for_github_error(tree_resp, has_token, context="fetching repository file tree")

    tree_items = tree_resp.json().get("tree", [])

    # 3. Filter for relevant source code files under the size cap
    code_paths = []
    config_paths = []
    for item in tree_items:
        if item.get("type") != "blob":
            continue

        path = item.get("path", "")
        filename = path.split("/")[-1]
        size = item.get("size", 0)

        if any(path.startswith(d) or f"/{d}" in path for d in IGNORED_DIRS):
            continue
        if filename.startswith(".") and not filename.startswith(".env"):
            continue
        if not path.endswith(ALLOWED_EXTENSIONS):
            continue
        if size == 0 or size > max_size_bytes:
            continue

        if path.endswith((".yml", ".yaml")):
            config_paths.append(path)
        else:
            code_paths.append(path)

    # Prioritize actual source code over YAML configs
    target_paths = (code_paths + config_paths)[:max_files]

    # 4. Download raw file contents (doesn't count against REST API rate limit)
    fetched_files = []
    for path in target_paths:
        encoded_path = quote(path, safe="/")
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{encoded_path}"
        file_resp = requests.get(raw_url, timeout=15)
        if file_resp.status_code == 200:
            fetched_files.append({
                "path": path,
                "content": file_resp.text,
            })

    return fetched_files


if __name__ == "__main__":
    test_url = input("Enter a public GitHub repo URL to test: ")
    try:
        files = fetch_repo_files(test_url)
        print(f"\nSuccessfully fetched {len(files)} file(s):\n")
        for f in files:
            line_count = len(f["content"].splitlines())
            print(f" - {f['path']} ({line_count} lines)")
    except Exception as e:
        print(f"Error: {e}")