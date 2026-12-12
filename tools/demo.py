"""Demo data and rehearsal for ``docs/demo-script.md`` (Module 10, plan G5), against a running PDP.

- ``prepare``: background traffic for the dashboard (logins and about 40 decisions over the seed people),
  and the simulator's draft (P5's approval limit lowered to 250.00 EUR) unless a draft already exists.
- ``run``: every scene of the storyline through the real APIs, each decision checked against the expected
  one; exit 1 on the first difference. Scenes log in their own fresh sessions, so ``run`` works any time.

Keys and passwords come from the ``.env`` given by ``--env`` (default ``.env``) and are never printed.
``/health/live`` must answer the PDP's JSON before any key is sent (CLAUDE.md).

Run: ``uv run python tools/demo.py prepare`` then ``uv run python tools/demo.py run``
"""

import argparse
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from dotenv import dotenv_values

OFFICE = "198.51.100.10"
ABROAD = "203.0.113.30"  # a foreign network in the PDP's static IP table (RFC 5737)
DRAFT_POLICY = {
    "id": "p5-expense-approve-manager",
    "description": "Managers approve expenses of their reports up to 250 EUR (demo draft).",
    "tier": "STANDARD",
    "target": {"resource_types": ["expense"], "actions": ["approve"]},
    "condition": {
        "all": [
            {"attr": "resource.owner_manager_id", "op": "eq", "attr_ref": "subject.id"},
            {"attr": "resource.amount", "op": "lte", "value": "250.00"},
        ]
    },
    "effect": "permit",
}


@dataclass(frozen=True)
class Keys:
    """What the demo needs from ``.env``."""

    pep: str
    producer: str
    admin: tuple[str, str]
    auditor: tuple[str, str]

    @classmethod
    def load(cls, path: Path) -> Keys:
        env = dotenv_values(path)

        def need(name: str) -> str:
            value = env.get(name)
            if not value or "change-me" in value:
                raise SystemExit(f"{name} is missing in {path} (run tools/init_env.py)")
            return value

        pep = need("AUTHZ_PEP_API_KEYS").split(",")[0].split(":", 1)[1]
        return cls(
            pep=pep,
            producer=need("AUTHZ_EVENT_PRODUCER_API_KEY"),
            admin=(need("AUTHZ_ADMIN_USER"), need("AUTHZ_ADMIN_PASSWORD")),
            auditor=(need("AUTHZ_AUDITOR_USER"), need("AUTHZ_AUDITOR_PASSWORD")),
        )


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


class Pdp:
    """The PDP's public APIs, as the demo uses them."""

    def __init__(self, url: str, keys: Keys) -> None:
        self.http = httpx.Client(base_url=url, timeout=10)
        self.keys = keys
        live = self.http.get("/health/live")
        if live.status_code != 200 or live.json() != {"status": "UP"}:
            raise SystemExit(
                f"{url}/health/live did not answer the PDP's JSON: {live.status_code} {live.text[:80]}"
            )

    def event(self, kind: str, user: str, session: str, ip: str, device: str, **extra: Any) -> dict[str, Any]:
        body = {
            "event_id": str(uuid.uuid4()),
            "type": kind,
            "user_id": user,
            "session_id": session,
            "ip": ip,
            "device_id": device,
            "occurred_at": now().isoformat(),
            "source": "demo",
        } | extra
        response = self.http.post("/api/v1/events", json=body, headers={"X-Api-Key": self.keys.producer})
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    def login(self, user: str, session: str, ip: str = OFFICE, device: str | None = None) -> dict[str, Any]:
        return self.event("LOGIN_SUCCESS", user, session, ip, device or f"dev-{user}-laptop")

    def authorize(
        self, user: str, session: str, rtype: str, rid: str, action: str, **context: Any
    ) -> dict[str, Any]:
        body = {
            "subject": {"id": user},
            "resource": {"type": rtype, "id": rid},
            "action": action,
            "context": {
                "ip": OFFICE,
                "session_id": session,
                "device_id": f"dev-{user}-laptop",
                "acr": "pwd",
                "auth_time": (now() - timedelta(seconds=30)).isoformat(),
                "channel": "web",
            }
            | context,
        }
        response = self.http.post("/api/v1/authorize", json=body, headers={"X-Api-Key": self.keys.pep})
        result: dict[str, Any] = response.json()
        return result

    def admin(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        return self.http.request(method, f"/api/v1/admin{path}", auth=self.keys.admin, **kwargs)

    def audit(self, path: str) -> httpx.Response:
        return self.http.get(f"/api/v1/audit{path}", auth=self.keys.auditor)


def prepare(pdp: Pdp) -> None:
    """Dashboard traffic and the simulator draft."""
    people = {
        "alice": "fin-042",
        "bob": "fin-900",
        "carol": "hr-policy-12",
        "dave": "fin-042",
        "grace": "doc-handbook",
    }
    counts: dict[str, int] = {}
    tag = uuid.uuid4().hex[:6]
    for user, doc in people.items():
        session = f"s-prep-{user}-{tag}"
        pdp.login(user, session)
        for rid in (doc, "doc-handbook", "hr-policy-12", "fin-900"):
            for _ in range(2):  # the second identical request may be a cache hit
                decision = pdp.authorize(user, session, "document", rid, "read")["decision"]
                counts[decision] = counts.get(decision, 0) + 1
    print(f"background decisions: {dict(sorted(counts.items()))}")
    releases = pdp.admin("GET", "/releases").json()
    drafts = [r["release_no"] for r in releases["items"] if r["status"] == "draft"]
    if drafts:
        print(f"simulator draft: release {drafts[-1]} already exists")
        return
    current = pdp.admin("GET", f"/policies/{DRAFT_POLICY['id']}")
    current.raise_for_status()
    written = pdp.admin(
        "PUT",
        f"/policies/{DRAFT_POLICY['id']}",
        json=DRAFT_POLICY,
        headers={"If-Match": current.headers["ETag"]},
    )
    written.raise_for_status()
    print(f"simulator draft: release {written.json()['release']} ({written.json()['release_status']})")


@dataclass
class Scene:
    """One step of the storyline and the decision it must show."""

    title: str
    expected: str
    first_reason: str


def check(scene: Scene, answer: dict[str, Any]) -> None:
    reasons = answer.get("reasons", [])
    ok = answer.get("decision") == scene.expected and reasons[:1] == [scene.first_reason]
    print(f"{'ok ' if ok else 'BAD'} {scene.title}: {answer.get('decision')} {reasons}")
    if not ok:
        raise SystemExit(f"expected {scene.expected} starting with {scene.first_reason}")


def run(pdp: Pdp) -> None:
    """The seven scenes, in order."""
    tag = uuid.uuid4().hex[:6]
    office = f"s-demo-alice-{tag}"
    pdp.login("alice", office)
    check(
        Scene("1 alice reads a MEDIUM finance document from the office", "ALLOW", "POLICY_PERMIT"),
        pdp.authorize("alice", office, "document", "fin-042", "read"),
    )

    risky = f"s-demo-risky-{tag}"
    device = f"dev-unknown-{tag}"  # new on every run: R2 (new device) must fire each rehearsal
    score = pdp.login("alice", risky, ip=ABROAD, device=device)
    risk = score.get("risk") or {}
    rules = ", ".join(f"{k} {v}" for k, v in sorted((risk.get("rules") or {}).items()))
    print(f"    login from {ABROAD}, unknown device: risk {risk.get('score')} {risk.get('level')} ({rules})")
    stepped = pdp.authorize("alice", risky, "document", "fin-042", "read", ip=ABROAD, device_id=device)
    check(Scene("2a the same read from that session", "STEP_UP", "POLICY_PERMIT"), stepped)
    pdp.event("STEP_UP_SUCCESS", "alice", risky, ABROAD, device)
    after = pdp.authorize(
        "alice",
        risky,
        "document",
        "fin-042",
        "read",
        ip=ABROAD,
        device_id=device,
        acr="mfa",
        auth_time=(now() - timedelta(seconds=5)).isoformat(),
    )
    check(Scene("2b after the simulated MFA", "ALLOW", "POLICY_PERMIT"), after)

    denied = pdp.authorize("alice", office, "document", "hr-policy-12", "read")
    check(Scene("3 alice reads an HR document", "DENY", "GUARDRAIL_DENY"), denied)

    explanation = pdp.audit(f"/decisions/{denied['decision_id']}/explanation")
    explanation.raise_for_status()
    body = explanation.json()
    print(f"ok  4 audit explanation of {denied['decision_id']}: {str(body.get('summary', body))[:160]}")

    dashboard = pdp.http.get("/dashboard", auth=pdp.keys.auditor)
    mark = "ok " if dashboard.status_code == 200 else "BAD"
    print(f"{mark} 5 dashboard: {dashboard.status_code} at /dashboard")
    if dashboard.status_code != 200:
        raise SystemExit("dashboard not served")

    drafts = [
        r["release_no"] for r in pdp.admin("GET", "/releases").json()["items"] if r["status"] == "draft"
    ]
    if not drafts:
        raise SystemExit("no draft release: run tools/demo.py prepare first")
    compared = pdp.admin(
        "POST", "/policy-sim/compare", json={"candidate": drafts[-1], "request_set": "policy-scenarios"}
    )
    compared.raise_for_status()
    report = compared.json()
    changed = [i for i in report["items"] if i.get("changed")]
    summary = report["summary"]
    print(
        f"ok  6 simulator, draft {drafts[-1]} against the active release: {summary['changed']} of "
        f"{summary['rows']} scenarios change ({', '.join(summary['changed_ids'])})"
    )
    for item in changed[:3]:
        before, after = item.get("baseline", {}), item.get("candidate", {})
        print(f"      {item.get('id')}: {before.get('decision')} -> {after.get('decision')}")

    print(
        "    7 engine comparison: uv run pytest packages/engine-comparison -q (Cedar on the 56 fixture cases)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["prepare", "run"])
    parser.add_argument("--url", default="http://127.0.0.1:8090")
    parser.add_argument("--env", type=Path, default=Path(".env"))
    args = parser.parse_args()
    pdp = Pdp(args.url, Keys.load(args.env))
    prepare(pdp) if args.command == "prepare" else run(pdp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
