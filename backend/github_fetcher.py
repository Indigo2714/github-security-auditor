import requests
from urllib.parse import urlparse

ALLOWED_EXTENSIONS = (".py", ".js", ".ts", ".jsx", ".tsx", ".sql", ".env", ".yml", ".yaml")
IGNORED_DIRS = ("node_modules/", "venv/", ".venv/", "__pycache__/", "dist/", "build/", "tests/", ".github/", "docs/")


def parse_github_url(repo_url: str) -> tuple[str, str]:
    """Extracts (owner, repo_name) from a standard GitHub URL."""
    cleaned = repo_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]

    parsed = urlparse(cleaned)
    parts = [p for p in parsed.path.split("/") if p]

    if len(parts) < 2:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com/owner/repo")

    return parts[0], parts[1]


def fetch_repo_files(repo_url: str, max_files: int = 10, max_size_bytes: int = 50_000) -> list[dict]:
    """Fetches up to `max_files` code files from a public GitHub repository."""
    owner, repo = parse_github_url(repo_url)
    headers = {"Accept": "application/vnd.github.v3+json"}

    # 1. Find the default branch (main or master)
    repo_api_url = f"https://api.github.com/repos/{owner}/{repo}"
    repo_resp = requests.get(repo_api_url, headers=headers, timeout=10)
    if repo_resp.status_code == 404:
        raise ValueError("Repository not found. Make sure the URL is correct and the repo is public.")
    repo_resp.raise_for_status()

    default_branch = repo_resp.json().get("default_branch", "main")

    # 2. Fetch the full file tree in one API call
    tree_api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
    tree_resp = requests.get(tree_api_url, headers=headers, timeout=10)
    tree_resp.raise_for_status()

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

        if any(ignored in path for ignored in IGNORED_DIRS):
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
    
    # 4. Download raw file contents (doesn't count against API rate limit)
    fetched_files = []
    for path in target_paths:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{path}"
        file_resp = requests.get(raw_url, timeout=10)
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