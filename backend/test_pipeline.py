from backend.github_fetcher import fetch_repo_files
from backend.static_scanner import scan_files


def run_test(repo_url: str) -> None:
    print(f"\n[1/2] Fetching source files from: {repo_url}")
    files = fetch_repo_files(repo_url)
    print(f"      Fetched {len(files)} file(s).")

    print("[2/2] Running Regex + Bandit static security scan...")
    findings = scan_files(files)

    print(f"\n--- Audit Summary: {len(findings)} issue(s) detected ---\n")
    if not findings:
        print("No static security issues found in the fetched files.")
        return

    for f in findings:
        print(f"[{f['severity']}] ({f['source']} | {f['rule_id']}) {f['file']}:{f['line']}")
        print(f"  -> {f['message']}")


if __name__ == "__main__":
    url = input("Enter a public GitHub repo URL to audit: ").strip()
    try:
        run_test(url)
    except Exception as e:
        print(f"Error: {e}")