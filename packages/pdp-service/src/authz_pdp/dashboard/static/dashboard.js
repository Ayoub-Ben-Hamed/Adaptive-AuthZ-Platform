// Draws the overview charts from the page's JSON data block (no fetch, no inline script: CSP). Colors come
// from the CSS tokens, so light and dark mode each use their own validated steps.
(function () {
  "use strict";
  const block = document.getElementById("chart-data");
  if (!block || typeof Chart === "undefined") return;
  const data = JSON.parse(block.textContent);
  const css = getComputedStyle(document.documentElement);
  const token = (name) => css.getPropertyValue(name).trim();
  const label = (iso) => {
    const d = new Date(iso);
    return d.toISOString().slice(5, 16).replace("T", " ");
  };
  Chart.defaults.font.family = 'system-ui, -apple-system, "Segoe UI", sans-serif';
  Chart.defaults.color = token("--ink-2");
  Chart.defaults.borderColor = token("--grid");
  Chart.defaults.plugins.legend.labels.boxWidth = 10;
  Chart.defaults.plugins.legend.labels.boxHeight = 10;
  Chart.defaults.plugins.legend.position = "top";
  Chart.defaults.plugins.legend.align = "start";
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.interaction = { mode: "index", intersect: false };
  const axes = (stacked) => ({
    x: { stacked, grid: { display: false }, border: { color: token("--axis") }, ticks: { maxRotation: 0, autoSkipPadding: 16 } },
    y: { stacked, beginAtZero: true, border: { display: false }, grid: { color: token("--grid") } },
  });
  const bar = (name, color) => ({
    label: name.label, data: name.values, backgroundColor: token(color), borderColor: token("--surface"),
    borderWidth: { top: 2 }, borderRadius: 4, borderSkipped: "start", maxBarThickness: 28,
  });
  const charts = {
    decisions: (rows) => ({
      type: "bar",
      data: {
        labels: rows.map((r) => label(r.bucket)),
        datasets: [
          bar({ label: "ALLOW", values: rows.map((r) => r.allow) }, "--good"),
          bar({ label: "STEP_UP", values: rows.map((r) => r.step_up) }, "--warning"),
          bar({ label: "DENY", values: rows.map((r) => r.deny) }, "--critical"),
        ],
      },
      options: { scales: axes(true) },
    }),
    risk_levels: (rows) => ({
      type: "bar",
      data: {
        labels: rows.map((r) => label(r.bucket)),
        datasets: [
          bar({ label: "LOW", values: rows.map((r) => r.low) }, "--good"),
          bar({ label: "MEDIUM", values: rows.map((r) => r.medium) }, "--warning"),
          bar({ label: "HIGH", values: rows.map((r) => r.high) }, "--serious"),
          bar({ label: "CRITICAL", values: rows.map((r) => r.critical) }, "--critical"),
          bar({ label: "not scored", values: rows.map((r) => r.none) }, "--none"),
        ],
      },
      options: { scales: axes(true) },
    }),
    latency: (rows) => ({
      type: "line",
      data: {
        labels: rows.map((r) => label(r.bucket)),
        datasets: [["p50", "--s1"], ["p95", "--s2"], ["p99", "--s3"]].map(([key, color]) => ({
          label: key, data: rows.map((r) => r[key]), borderColor: token(color), backgroundColor: token(color),
          borderWidth: 2, pointRadius: 0, pointHoverRadius: 4, tension: 0,
        })),
      },
      options: { scales: axes(false), plugins: { tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${c.parsed.y} ms` } } } },
    }),
    rules: (rows) => ({
      type: "bar",
      data: {
        labels: rows.map((r) => r.rule),
        datasets: [{ label: "share", data: rows.map((r) => r.share * 100), backgroundColor: token("--s1"), borderRadius: 4, borderSkipped: "start", maxBarThickness: 18 }],
      },
      options: {
        indexAxis: "y",
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `${c.parsed.x.toFixed(1)} % of scored decisions` } } },
        scales: { x: { beginAtZero: true, grid: { color: token("--grid") }, ticks: { callback: (v) => `${v} %` } }, y: { grid: { display: false } } },
      },
    }),
  };
  document.querySelectorAll("canvas[data-chart]").forEach((canvas) => {
    const build = charts[canvas.dataset.chart];
    const rows = data[canvas.dataset.chart];
    if (build && rows) new Chart(canvas, build(rows));
  });
})();
