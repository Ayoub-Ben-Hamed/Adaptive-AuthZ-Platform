"""Write ``.env`` from ``.env.example`` with a generated value for every ``change-me`` (Module 10, plan G4).

Passwords and keys come from ``secrets.token_urlsafe`` (URL-safe, so they can sit inside the database and
Redis URLs). The URLs get the matching passwords, and the demo app's PEP key equals the key in
``AUTHZ_PEP_API_KEYS``. Refuses to overwrite an existing ``.env`` (exit 1) and prints no secret.

Run from the repository root: ``uv run python tools/init_env.py`` (standard library only).
"""

import re
import secrets
import sys
from pathlib import Path

SECRETS = (
    "POSTGRES_PASSWORD",
    "AUTHZ_APP_DB_PASSWORD",
    "REDIS_PASSWORD",
    "AUTHZ_ADMIN_PASSWORD",
    "AUTHZ_AUDITOR_PASSWORD",
    "AUTHZ_EVENT_PRODUCER_API_KEY",
    "AUTHZ_DEMO_PASSWORD",
    "AUTHZ_DEMO_DEVICE_KEY",
    "PEP_KEY",
)
URL_PASSWORD = {
    "AUTHZ_DATABASE_URL": "AUTHZ_APP_DB_PASSWORD",
    "AUTHZ_OWNER_DATABASE_URL": "POSTGRES_PASSWORD",
    "AUTHZ_REDIS_URL": "REDIS_PASSWORD",
}
LINE = re.compile(r"^([A-Z_]+)=(.*)$")


def render(example: str, generate: dict[str, str]) -> str:
    """The example with every placeholder replaced; raises if one is left (a new variable needs a rule)."""
    out: list[str] = []
    for line in example.splitlines():
        match = LINE.match(line)
        if match is None:
            out.append(line)
            continue
        name, value = match.groups()
        if name in generate and "change-me" in value:
            value = generate[name]
        elif name in URL_PASSWORD:
            value = value.replace("change-me", generate[URL_PASSWORD[name]])
        elif name == "AUTHZ_PEP_API_KEYS":
            value = f"demo-app:{generate['PEP_KEY']}"
        elif name == "AUTHZ_DEMO_PEP_API_KEY":
            value = generate["PEP_KEY"]
        if "change-me" in value:
            raise ValueError(f"no rule for {name}: add it to tools/init_env.py")
        out.append(f"{name}={value}")
    return "\n".join(out) + "\n"


def main(root: Path) -> int:
    """Write ``root/.env`` once."""
    target = root / ".env"
    if target.exists():
        print(f"{target} exists: not overwritten (delete it first to start over)", file=sys.stderr)
        return 1
    generate = {name: secrets.token_urlsafe(32) for name in SECRETS}
    target.write_text(render((root / ".env.example").read_text(encoding="utf-8"), generate), encoding="utf-8")
    print(f"wrote {target} with generated secrets (demo sign-in password: AUTHZ_DEMO_PASSWORD in that file)")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parents[1]))
