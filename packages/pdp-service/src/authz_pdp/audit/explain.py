"""Explain one decision from its audit record (plan 4.6). Pure: the record is the whole input, so the
explanation is the same tomorrow, after a policy change, as it was when the decision was made.

Fact columns are guaranteed by the schema; the detail is read with defaults everywhere, because records
are immutable for 13 months and must still explain after the detail's shape evolves.

A cache hit carries no trace; the caller passes the record of the decision that filled the cache
(``origin``), whose inputs are the same by construction of the cache key.
"""

from collections.abc import Mapping
from typing import Any

REASON_TEXT = {
    "POLICY_PERMIT": "a policy permits it",
    "BREAK_GLASS_USED": "break-glass emergency access was used",
    "GUARDRAIL_DENY": "a guardrail policy denies it",
    "POLICY_DENY": "a policy denies it",
    "NO_APPLICABLE_POLICY": "no policy grants it (default deny)",
    "POLICY_ERROR": "a policy could not be evaluated (missing attribute or error), so it cannot grant",
    "RISK_CRITICAL": "the session risk is CRITICAL",
    "RISK_TOO_HIGH_FOR_SENSITIVITY": "the session risk is too high for this resource",
    "RISK_REQUIRES_STEP_UP": "the session risk requires a fresh MFA",
    "STEP_UP_REDUCES_RISK": "a step-up would bring the risk down enough",
    "POLICY_REQUIRES_STEP_UP": "the policy requires a recent MFA",
    "STEP_UP_SATISFIED": "the recent MFA satisfies the step-up",
    "STEP_UP_UNAVAILABLE": "a step-up is needed but this session cannot do one",
    "RISK_UNAVAILABLE": "the risk store was unavailable, so HIGH risk was assumed",
    "AUDIT_UNAVAILABLE": "the audit record could not be written",
    "NOT_EVALUATED": "nothing was evaluated",
    "SESSION_UNKNOWN": "the session is unknown to the risk engine",
    "SESSION_ENDED": "the session has ended",
    "ATTRIBUTES_UNAVAILABLE": "the attribute store was unavailable",
    "NO_ACTIVE_RELEASE": "no policy release was active",
    "DECISION_TIMEOUT": "the decision did not finish within its deadline",
}


def _reasons(codes: list[str]) -> str:
    return "; ".join(REASON_TEXT.get(c, c) for c in codes)


def _request(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    ctx = detail.get("request", {}).get("context", {})
    where = ctx.get("ip_network", "an unknown network")
    if ctx.get("network_type"):
        where += f" ({ctx['network_type']}{', ' + ctx['country'] if ctx.get('country') else ''})"
    lines = [
        f"{fact['subject_id']} asked to {fact['action']} {fact['resource_type']} {fact['resource_id']} "
        f"through {fact['pep_id']} ({ctx.get('channel', 'unknown channel')}).",
        f"From {where}, session {fact['session_id']}, device {ctx.get('device_id') or 'none'}.",
        f"Authenticated with {ctx.get('acr', '?')} at {ctx.get('auth_time', '?')}.",
    ]
    if ctx.get("break_glass"):
        lines.append(f"Break-glass requested with ticket {ctx.get('ticket_id')}.")
    return lines


def _attributes(detail: Mapping[str, Any]) -> list[str]:
    used = detail.get("attributes_used", {})
    return [f"{path} = {value}" for path, value in used.items()] or ["No attribute was read."]


def _policies(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    policies = detail.get("policies", [])
    if fact["policy_result"] == "NOT_EVALUATED":
        return ["Not evaluated: the pipeline stopped before the policies."]
    if not policies:
        return ["No policy's target matched this request."]
    lines = []
    for p in policies:
        lines.append(
            f"{p.get('policy', '?')} ({p.get('tier', 'tier not recorded')}): {p.get('outcome', '?')}"
            + (f", error {p['error']}" if p.get("error") else "")
        )
        for leaf in p.get("leaves", []):
            values = ", ".join(f"{k} = {v}" for k, v in leaf.get("values", {}).items())
            truth = leaf.get("truth", "?")
            lines.append(f"  {leaf.get('expr', '?')}: {truth}" + (f" ({values})" if values else ""))
    return lines


def _combining(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    c = detail.get("combining")
    if not c:
        return [f"Policy result {fact['policy_result']}."]
    matched = c.get("matched") or []
    lines = [
        f"Tier {c.get('tier') or 'none'} decided {c.get('result', fact['policy_result'])}"
        + (f", matched {', '.join(matched)}" if matched else "")
        + "."
    ]
    lines.extend(
        f"Obligation: {o.get('type')} acr {o.get('acr')} within {o.get('max_age')} s."
        for o in c.get("obligations", [])
    )
    if c.get("advice"):
        lines.append(f"Advice: {', '.join(c['advice'])}.")
    return lines


def _risk(detail: Mapping[str, Any]) -> list[str]:
    r = detail.get("risk", {})
    if r.get("score") is None and not r.get("rules"):
        return ["Not assessed (risk store unavailable or the pipeline stopped before it)."]
    lines = [f"Score {r.get('score', '?')} ({r.get('level', '?')})."]
    if "projected_score" in r:
        lines[0] = lines[0][:-1] + (
            f"; after a step-up it would be {r['projected_score']} ({r.get('projected_level', '?')})."
        )
    if not r.get("rules"):
        lines.append("No rule added points.")
    for rule in sorted(r.get("rules", []), key=lambda x: -int(x.get("points", 0))):
        reason = rule.get("reason", "reason not recorded")
        lines.append(f"{rule.get('rule', '?')} +{rule.get('points', 0)}: {reason}")
    return lines


def _matrix(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    m = detail.get("matrix", {})
    age = m.get("auth_age_seconds")
    lines = [
        f"Policy {m.get('policy_result')}, risk {m.get('risk_level') or 'unknown'}, sensitivity "
        f"{m.get('sensitivity') or 'unknown'}, authentication {m.get('acr')}"
        + (f" {age} s ago" if age is not None else "")
        + f", step-up {'possible' if m.get('step_up_possible') else 'not possible'}.",
        f"Result: {fact['decision']}, because {_reasons(fact['reasons'])}.",
    ]
    replaced = detail.get("replaced")
    if replaced:
        lines.append(
            f"The pipeline had decided {replaced.get('decision', '?')} "
            f"({_reasons(replaced.get('reasons', []))}); the answer became {fact['decision']} before it "
            "was returned."
        )
    return lines


def _operations(fact: Mapping[str, Any], detail: Mapping[str, Any]) -> list[str]:
    release = detail.get("release", {})
    return [
        f"{fact['latency_ms']} ms, cache: {detail.get('cache', 'unknown')}.",
        f"Release {fact.get('release_no')} (generation {release.get('generation')}).",
        f"Correlation id {fact['correlation_id']}; audit writer {fact['writer_id']}, record {fact['seq']}.",
    ]


def explain(
    fact: Mapping[str, Any],
    detail: Mapping[str, Any],
    origin: tuple[Mapping[str, Any], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Ordered steps from request to answer, and a one-line summary."""
    inputs_fact, inputs = (origin[0], origin[1]) if origin else (fact, detail)
    steps: list[dict[str, Any]] = [
        {"title": "Request", "lines": _request(fact, detail)},
        {"title": "Attributes the policies read", "lines": _attributes(inputs)},
        {"title": "Policies", "lines": _policies(inputs_fact, inputs)},
        {"title": "Combining", "lines": _combining(inputs_fact, inputs)},
        {"title": "Risk", "lines": _risk(detail)},
        {"title": "Decision matrix", "lines": _matrix(fact, detail)},
        {"title": "Operations", "lines": _operations(fact, detail)},
    ]
    if fact.get("cache_hit"):
        note = (
            "Served from the decision cache: the policy inputs are those of decision "
            f"{fact['origin_decision_id']}."
            if origin
            else "Served from the decision cache; the decision that filled it is no longer in the audit."
        )
        steps[1]["lines"].insert(0, note)
    summary = (
        f"{fact['decision']} for {fact['subject_id']} to {fact['action']} {fact['resource_type']} "
        f"{fact['resource_id']}: {_reasons(fact['reasons'])}."
    )
    return {"decision_id": fact["decision_id"], "summary": summary, "steps": steps}
