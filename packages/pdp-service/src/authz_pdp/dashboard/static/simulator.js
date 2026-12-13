// Simulator pages: evaluate a request and draw its trace, and send the release actions. Every request is a
// same-origin fetch with application/json (the admin APIs refuse cross-site writes). Text from the server
// is inserted with textContent only, never as HTML.
(function () {
  "use strict";
  const API = "/api/v1/admin";
  const error = document.getElementById("error");

  function show(message) {
    if (!error) return;
    error.hidden = !message;
    error.textContent = message || "";
  }

  async function call(method, path, body) {
    const response = await fetch(API + path, {
      method,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = data && (data.detail || data.title);
      const fields = data && data.errors ? " (" + data.errors.map((e) => e.path + ": " + e.message).join("; ") + ")" : "";
      throw new Error((data && data.code ? data.code + ": " : "") + (detail || response.status) + fields);
    }
    return data;
  }

  function cell(row, text, cls) {
    const td = document.createElement("td");
    td.textContent = text === null || text === undefined ? "" : String(text);
    if (cls) td.className = cls;
    row.appendChild(td);
    return td;
  }

  function fill(id, rows, columns) {
    const body = document.getElementById(id);
    body.replaceChildren();
    for (const item of rows) {
      const tr = document.createElement("tr");
      for (const [get, cls] of columns) cell(tr, get(item), cls);
      body.appendChild(tr);
    }
  }

  function parse(id, fallback) {
    const text = document.getElementById(id).value.trim();
    if (!text) return fallback;
    try {
      return JSON.parse(text);
    } catch (e) {
      throw new Error(id + ": not valid JSON (" + e.message + ")");
    }
  }

  function draw(t) {
    const result = document.getElementById("result");
    result.hidden = false;
    const decision = document.getElementById("r-decision");
    decision.textContent = t.decision;
    decision.dataset.decision = t.decision;
    document.getElementById("r-reasons").textContent = (t.preempted ? "preempted: " : "") + t.reasons.join(", ");
    document.getElementById("r-step").textContent = t.preempted
      ? "not reached: the session check denies first (the policies alone say " + t.policy_result + ")"
      : t.step + " (policy " + t.policy_result + ")";
    document.getElementById("r-risk").textContent = t.preempted
      ? "n/a"
      : t.risk.level + (t.risk.score !== undefined ? " " + t.risk.score : "");
    document.getElementById("r-risk-source").textContent =
      t.risk.source + (t.risk.projected_level ? ", after step-up " + t.risk.projected_level : "");
    document.getElementById("r-sensitivity").textContent = t.sensitivity;
    document.getElementById("r-cache").textContent = t.preempted
      ? "denied before the cache step"
      : t.cache.cacheable ? "cacheable" : "not cached: " + t.cache.reason;
    document.getElementById("r-release").textContent = String(t.release);
    fill("r-policies", t.policies, [
      [(p) => p.policy, "mono"],
      [(p) => p.tier],
      [(p) => (p.evaluated ? p.outcome : "not evaluated")],
      [(p) => p.truth],
      [(p) => (p.evaluated ? p.leaves.map((l) => l.expr + " = " + l.truth).join("; ") || p.error || "always" : p.skipped), "reasons"],
    ]);
    fill("r-tiers", t.tiers, [[(x) => x.tier], [(x) => x.algorithm], [(x) => x.outcome || "not reached"], [(x) => (x.final ? "yes" : "")]]);
    fill("r-rules", t.risk.rules || [], [[(r) => r.rule + ": " + r.reason], [(r) => r.points]]);
    fill("r-attributes", t.attributes, [[(a) => a.path, "mono"], [(a) => (Array.isArray(a.value) ? a.value.join(", ") : a.value), "mono"], [(a) => a.source]]);
    result.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const tryForm = document.getElementById("try");
  if (tryForm) {
    tryForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      show("");
      try {
        const body = { request: parse("request"), overrides: parse("overrides", {}) };
        const risk = parse("risk", null);
        if (risk) body.risk = risk;
        const release = document.getElementById("release").value;
        if (release) body.release = Number(release);
        draw(await call("POST", "/policy-sim/evaluate", body));
      } catch (e) {
        show(e.message);
      }
    });
  }

  const actions = {
    compare: (n) => call("POST", "/policy-sim/compare", { candidate: n, request_set: "policy-scenarios" }).then((r) => "/admin/simulator/runs/" + r.run_id),
    approve: (n) => call("POST", "/releases/" + n + "/approve", { note: window.prompt("Approval note") || "" }),
    reject: (n) => call("POST", "/releases/" + n + "/reject", { note: window.prompt("Why reject?") || "" }),
    activate: (n) => call("POST", "/releases/" + n + "/activate"),
  };
  for (const button of document.querySelectorAll("button[data-action]")) {
    button.addEventListener("click", async () => {
      show("");
      button.disabled = true;
      try {
        const next = await actions[button.dataset.action](Number(button.dataset.release));
        window.location.assign(typeof next === "string" ? next : window.location.pathname);
      } catch (e) {
        show(e.message);
        button.disabled = false;
      }
    });
  }

  const replay = document.getElementById("replay");
  if (replay) {
    replay.addEventListener("submit", async (event) => {
      event.preventDefault();
      show("");
      const f = new FormData(replay);
      const body = { candidate: Number(f.get("candidate")), from: f.get("from") + ":00Z", to: f.get("to") + ":00Z" };
      if (f.get("baseline")) body.baseline = Number(f.get("baseline"));
      try {
        const queued = await call("POST", "/policy-sim/replays", body);
        window.location.assign("/admin/simulator/runs/" + queued.run_id);
      } catch (e) {
        show(e.message);
      }
    });
  }
})();
