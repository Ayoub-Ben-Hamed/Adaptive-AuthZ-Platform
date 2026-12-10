"""Scan the whole git history for secrets (Module 9, threat T-13). Prints counts and locations, never values.

1. Every value of a secret-looking variable in ``.env`` (if present) is searched in every commit's diff:
   a real secret that was ever committed is found even if a later commit removed it.
2. Generic patterns: private key blocks, AWS-style keys, bearer tokens, URLs with an inline password other
   than the placeholder ``change-me``.

Exit code 1 if anything is found. Run: ``uv run python tools/scan_history.py``.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRET_NAME = re.compile(r"(PASSWORD|SECRET|KEY|TOKEN|DATABASE_URL)", re.IGNORECASE)
PLACEHOLDERS = {"", "change-me", "changeme"}
PATTERNS = {
    # The header alone is not a leak (tests name it); a key has a base64 body after it.
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40,}"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bearer token": re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{30,}"),
    "password in url": re.compile(r"://[^\s:/@]+:(?!change-me)(?!\$\{)[^\s@/]{6,}@"),
}
NOT_SECRET_FILES = re.compile(r"(^|/)tests?/|\.env\.example$")
"""Test code (throwaway Testcontainers passwords) and the placeholder file."""


def env_secrets() -> dict[str, str]:
    """Secret-looking values from the local ``.env`` (never printed)."""
    env = ROOT / ".env"
    if not env.exists():
        return {}
    out: dict[str, str] = {}
    for line in env.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        value = value.strip().strip('"').strip("'")
        if sep and SECRET_NAME.search(name) and value not in PLACEHOLDERS and len(value) >= 8:
            out[name.strip()] = value
    return out


def history() -> list[tuple[str, str, str]]:
    """(commit, file, added line) for every line added in any commit on any branch."""
    log = subprocess.run(  # noqa: S603 (fixed argument list, no user input)
        [shutil.which("git") or "git", "log", "--all", "-p", "--no-color", "--format=commit %H"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout
    commit, path, out = "", "", []
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:15]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+"):
            out.append((commit, path, line[1:]))
    return out


def main() -> int:
    """Scan and report."""
    lines = history()
    findings: list[str] = []
    for name, value in env_secrets().items():
        hits = {c for c, _, text in lines if value in text}
        if hits:
            findings.append(f".env value of {name} appears in commits {sorted(hits)}")
    for label, pattern in PATTERNS.items():
        hits = {
            f"{c} {path}"
            for c, path, text in lines
            if (m := pattern.search(text))
            and not (label == "password in url" and (NOT_SECRET_FILES.search(path) or "${" in m.group(0)))
        }
        if hits:
            findings.append(f"{label}: commits {sorted(hits)}")
    print(f"scanned {len(lines)} added lines in the history")
    for finding in findings:
        print("FOUND", finding)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
