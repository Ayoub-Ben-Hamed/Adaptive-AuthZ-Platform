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
    if (message) error.scrollIntoView({ block: "nearest", behavior: "smooth" });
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

  function busy(button, on, text) {
    button.disabled = on;
    button.classList.toggle("is-busy", on);
    const label = button.querySelector("span");
    if (!label) return;
    if (on && text) {
      label.dataset.idle = label.textContent;
      label.textContent = text;
    } else if (!on && label.dataset.idle) {
      label.textContent = label.dataset.idle;
    }
  }

  // --- Trace rendering -------------------------------------------------------------------------------

  const TONES = { ALLOW: "allow", PERMIT: "allow", STEP_UP: "step", DENY: "deny", FORBID: "deny" };

  function verdict(effect) {
    const pill = document.createElement("span");
    const tone = TONES[String(effect).toUpperCase()];
    pill.className = tone ? "v v-" + (tone === "step" ? "step_up" : tone) : "tag";
    if (tone) {
      const glyph = document.createElement("span");
      glyph.className = "g";
      glyph.setAttribute("aria-hidden", "true");
      pill.appendChild(glyph);
    }
    pill.appendChild(document.createTextNode(String(effect)));
    return pill;
  }

  function cell(row, value, cls) {
    const td = document.createElement("td");
    if (value instanceof Node) td.appendChild(value);
    else td.textContent = value === null || value === undefined ? "" : String(value);
    if (cls) td.className = cls;
    row.appendChild(td);
    return td;
  }

  function fill(id, rows, columns, empty) {
    const body = document.getElementById(id);
    body.replaceChildren();
    for (const item of rows) {
      const tr = document.createElement("tr");
      for (const [get, cls] of columns) cell(tr, get(item), cls);
      body.appendChild(tr);
    }
    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = cell(tr, empty || "None.", "dim center");
      td.colSpan = columns.length;
      body.appendChild(tr);
    }
  }

  function text(id, value) {
    document.getElementById(id).textContent = value;
  }

  function draw(t) {
    document.getElementById("placeholder").hidden = true;
    const result = document.getElementById("result");
    result.hidden = false;
    document.getElementById("r-head").className = "verdict-head compact v-" + String(t.decision).toLowerCase();
    text("r-decision", t.decision);
    text("r-reasons", (t.preempted ? "preempted: " : "") + t.reasons.join(", "));
    text("r-step", t.preempted
      ? "not reached: the session check denies first (the policies alone say " + t.policy_result + ")"
      : t.step + " (policy " + t.policy_result + ")");
    text("r-risk", t.preempted ? "n/a" : t.risk.level + (t.risk.score !== undefined ? " " + t.risk.score : ""));
    text("r-risk-source", t.risk.source + (t.risk.projected_level ? ", after step-up " + t.risk.projected_level : ""));
    text("r-sensitivity", t.sensitivity);
    text("r-cache", t.preempted ? "denied before the cache step" : t.cache.cacheable ? "cacheable" : "not cached: " + t.cache.reason);
    text("r-release", "#" + String(t.release));
    fill("r-policies", t.policies, [
      [(p) => p.policy, "mono nowrap"],
      [(p) => p.tier],
      [(p) => (p.evaluated ? verdict(p.outcome) : "not evaluated"), "nowrap"],
      [(p) => p.truth, "mono"],
      [(p) => (p.evaluated ? p.leaves.map((l) => l.expr + " = " + l.truth).join("; ") || p.error || "always" : p.skipped), "reasons"],
    ]);
    fill("r-tiers", t.tiers, [
      [(x) => x.tier], [(x) => x.algorithm, "mono"],
      [(x) => (x.outcome ? verdict(x.outcome) : "not reached")],
      [(x) => (x.final ? "final" : ""), "dim"],
    ]);
    fill("r-rules", t.risk.rules || [], [[(r) => r.rule + ": " + r.reason], [(r) => r.points, "mono-num"]], "No rule scored: risk was overridden or not read.");
    fill("r-attributes", t.attributes, [
      [(a) => a.path, "mono nowrap"],
      [(a) => (Array.isArray(a.value) ? a.value.join(", ") : a.value), "mono"],
      [(a) => a.source, "dim"],
    ]);
    const box = result.getBoundingClientRect();
    if (box.top < 0 || box.top > window.innerHeight * 0.6) result.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // --- Try a request ---------------------------------------------------------------------------------

  function parse(id, fallback) {
    const field = document.getElementById(id);
    const note = document.getElementById(id + "-error");
    const raw = field.value.trim();
    field.removeAttribute("aria-invalid");
    if (note) note.hidden = true;
    if (!raw) return fallback;
    try {
      return JSON.parse(raw);
    } catch (e) {
      field.setAttribute("aria-invalid", "true");
      if (note) {
        note.textContent = "Not valid JSON: " + e.message;
        note.hidden = false;
      }
      field.focus();
      throw new Error("");
    }
  }

  const tryForm = document.getElementById("try");
  if (tryForm) {
    const submit = document.getElementById("evaluate");
    tryForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      show("");
      let body;
      try {
        body = { request: parse("request"), overrides: parse("overrides", {}) };
        const risk = parse("risk", null);
        if (risk) body.risk = risk;
      } catch (e) {
        return; // the field says what is wrong
      }
      const release = document.getElementById("release").value;
      if (release) body.release = Number(release);
      busy(submit, true, "Evaluating");
      try {
        draw(await call("POST", "/policy-sim/evaluate", body));
      } catch (e) {
        show(e.message);
      } finally {
        busy(submit, false);
      }
    });
    tryForm.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        tryForm.requestSubmit();
      }
    });
    for (const button of document.querySelectorAll("[data-format]")) {
      button.addEventListener("click", () => {
        const field = document.getElementById(button.dataset.format);
        try {
          const value = parse(button.dataset.format, undefined);
          if (value !== undefined) field.value = JSON.stringify(value, null, 2);
        } catch (e) {
          /* parse() marked the field */
        }
      });
    }
  }

  // --- Release actions -------------------------------------------------------------------------------

  const dialog = document.getElementById("confirm");

  function ask({ title, body, note, noteLabel, ok, danger }) {
    if (!dialog || typeof dialog.showModal !== "function") {
      if (!window.confirm(title + "\n\n" + body)) return Promise.resolve(null);
      return Promise.resolve(note ? window.prompt(noteLabel) || "" : "");
    }
    text("dlg-title", title);
    text("dlg-body", body);
    document.getElementById("dlg-note-field").hidden = !note;
    text("dlg-note-label", noteLabel || "Note");
    const field = document.getElementById("dlg-note");
    field.value = "";
    const button = document.getElementById("dlg-ok");
    button.textContent = ok;
    button.className = danger ? "btn btn-danger" : "btn";
    dialog.returnValue = "";
    dialog.showModal();
    (note ? field : button).focus();
    return new Promise((resolve) => {
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok" ? field.value.trim() : null), { once: true });
    });
  }

  const actions = {
    compare: async (n) => {
      const r = await call("POST", "/policy-sim/compare", { candidate: n, request_set: "policy-scenarios" });
      return "/admin/simulator/runs/" + r.run_id;
    },
    approve: async (n) => {
      const note = await ask({
        title: "Approve release #" + n, ok: "Approve", note: true, noteLabel: "Approval note (optional)",
        body: "Approval records that a simulation run of this draft was reviewed. It does not activate it.",
      });
      if (note === null) return false;
      return call("POST", "/releases/" + n + "/approve", { note });
    },
    reject: async (n) => {
      const note = await ask({
        title: "Reject release #" + n, ok: "Reject", danger: true, note: true, noteLabel: "Why reject?",
        body: "A rejected release has no further action: it cannot be approved or activated.",
      });
      if (note === null) return false;
      return call("POST", "/releases/" + n + "/reject", { note });
    },
    activate: async (n) => {
      const yes = await ask({
        title: "Activate release #" + n, ok: "Activate now",
        body: "This release becomes the active one. The current release becomes superseded and can be rolled back to.",
      });
      if (yes === null) return false;
      return call("POST", "/releases/" + n + "/activate");
    },
    rollback: async (n) => {
      const yes = await ask({
        title: "Roll back to release #" + n, ok: "Roll back", danger: true,
        body: "Release #" + n + " becomes the active one again; the current release is superseded.",
      });
      if (yes === null) return false;
      return call("POST", "/releases/" + n + "/activate");
    },
  };
  for (const button of document.querySelectorAll("button[data-action]")) {
    button.addEventListener("click", async () => {
      show("");
      button.disabled = true;
      try {
        const next = await actions[button.dataset.action](Number(button.dataset.release));
        if (next === false) {
          button.disabled = false;
          return;
        }
        window.location.assign(typeof next === "string" ? next : window.location.pathname);
      } catch (e) {
        show(e.message);
        button.disabled = false;
      }
    });
  }

  // --- Replay ----------------------------------------------------------------------------------------

  const replay = document.getElementById("replay");
  if (replay) {
    const local = (d) => d.toISOString().slice(0, 16); // UTC, the form's stated zone
    const now = new Date();
    if (!replay.elements.to.value) replay.elements.to.value = local(now);
    if (!replay.elements.from.value) replay.elements.from.value = local(new Date(now.getTime() - 24 * 3600 * 1000));
    replay.addEventListener("submit", async (event) => {
      event.preventDefault();
      show("");
      const f = new FormData(replay);
      const body = { candidate: Number(f.get("candidate")), from: f.get("from") + ":00Z", to: f.get("to") + ":00Z" };
      if (f.get("baseline")) body.baseline = Number(f.get("baseline"));
      const submit = replay.querySelector("button[type=submit]");
      busy(submit, true, "Queuing");
      try {
        const queued = await call("POST", "/policy-sim/replays", body);
        window.location.assign("/admin/simulator/runs/" + queued.run_id);
      } catch (e) {
        show(e.message);
        busy(submit, false);
      }
    });
  }
})();
