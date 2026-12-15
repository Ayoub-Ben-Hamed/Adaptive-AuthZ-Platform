// Draws the overview charts from the page's JSON data block (no fetch, no inline script: CSP). Colors come
// from the CSS tokens, so light and dark mode each use their own steps; the charts are redrawn when the
// system theme changes.
(function () {
  "use strict";
  const block = document.getElementById("chart-data");
  if (!block || typeof Chart === "undefined") return;
  const data = JSON.parse(block.textContent);
  const label = (iso) => {
    const d = new Date(iso);
    return d.toISOString().slice(5, 16).replace("T", " ");
  };
  const drawn = [];

  function draw() {
    while (drawn.length) drawn.pop().destroy();
    const css = getComputedStyle(document.documentElement);
    const token = (name) => css.getPropertyValue(name).trim();
    const d = Chart.defaults;
    d.font.family = token("--sans");
    d.font.size = 11.5;
    d.color = token("--muted");
    d.borderColor = token("--grid");
    Object.assign(d.plugins.legend.labels, {
      usePointStyle: true, pointStyle: "rectRounded", boxWidth: 8, boxHeight: 8, padding: 14, color: token("--ink-2"),
    });
    d.plugins.legend.position = "top";
    d.plugins.legend.align = "end";
    Object.assign(d.plugins.tooltip, {
      backgroundColor: token("--tip"), titleColor: token("--tip-ink"), bodyColor: token("--tip-ink"),
      borderWidth: 0, cornerRadius: 8, padding: 10, boxPadding: 5, usePointStyle: true,
      titleFont: { weight: "600" }, bodyFont: { family: token("--mono"), size: 11.5 },
    });
    d.maintainAspectRatio = false;
    d.interaction = { mode: "index", intersect: false };
    d.animation = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? false : { duration: 450 };

    const axes = (stacked) => ({
      x: { stacked, grid: { display: false }, border: { color: token("--axis") }, ticks: { maxRotation: 0, autoSkipPadding: 24 } },
      y: { stacked, beginAtZero: true, border: { display: false }, grid: { color: token("--grid") }, ticks: { padding: 8, precision: 0 } },
    });
    const bar = (name, values, color) => ({
      label: name, data: values, backgroundColor: token(color), hoverBackgroundColor: token(color),
      borderColor: token("--panel"), borderWidth: { top: 1.5 }, borderRadius: 3, borderSkipped: "start",
      maxBarThickness: 26, categoryPercentage: 0.72,
    });
    const charts = {
      decisions: (rows) => ({
        type: "bar",
        data: {
          labels: rows.map((r) => label(r.bucket)),
          datasets: [
            bar("ALLOW", rows.map((r) => r.allow), "--allow"),
            bar("STEP_UP", rows.map((r) => r.step_up), "--step"),
            bar("DENY", rows.map((r) => r.deny), "--deny"),
          ],
        },
        options: { scales: axes(true) },
      }),
      risk_levels: (rows) => ({
        type: "bar",
        data: {
          labels: rows.map((r) => label(r.bucket)),
          datasets: [
            bar("LOW", rows.map((r) => r.low), "--allow"),
            bar("MEDIUM", rows.map((r) => r.medium), "--step"),
            bar("HIGH", rows.map((r) => r.high), "--serious"),
            bar("CRITICAL", rows.map((r) => r.critical), "--deny"),
            bar("not scored", rows.map((r) => r.none), "--none"),
          ],
        },
        options: { scales: axes(true) },
      }),
      latency: (rows) => ({
        type: "line",
        data: {
          labels: rows.map((r) => label(r.bucket)),
          // Ordered percentiles read as one ramp of the ink: light p50, darker p95, full p99.
          datasets: [["p50", "--q1", 1.5], ["p95", "--q2", 2], ["p99", "--q3", 2]].map(([key, color, width]) => ({
            label: key, data: rows.map((r) => r[key]), borderColor: token(color), backgroundColor: token(color),
            borderWidth: width, pointRadius: 0, pointHoverRadius: 4, pointHoverBorderWidth: 2,
            pointHoverBackgroundColor: token("--panel"), tension: 0, spanGaps: true,
          })),
        },
        options: {
          scales: axes(false),
          plugins: { tooltip: { callbacks: { label: (c) => ` ${c.dataset.label}  ${c.parsed.y} ms` } } },
        },
      }),
      rules: (rows) => ({
        type: "bar",
        data: {
          labels: rows.map((r) => r.rule),
          datasets: [{
            label: "share", data: rows.map((r) => r.share * 100), backgroundColor: token("--q2"), hoverBackgroundColor: token("--q3"),
            borderRadius: 3, borderSkipped: "start", maxBarThickness: 14,
          }],
        },
        options: {
          indexAxis: "y",
          plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => ` ${c.parsed.x.toFixed(1)} % of scored decisions` } } },
          scales: {
            x: { beginAtZero: true, border: { display: false }, grid: { color: token("--grid") }, ticks: { callback: (v) => `${v} %` } },
            y: { grid: { display: false }, border: { color: token("--axis") }, ticks: { color: token("--ink-2"), font: { family: token("--mono"), size: 11 } } },
          },
        },
      }),
    };
    document.querySelectorAll("canvas[data-chart]").forEach((canvas) => {
      const build = charts[canvas.dataset.chart];
      const rows = data[canvas.dataset.chart];
      if (!build || !rows) return;
      if (!rows.length) {
        canvas.closest(".plot").classList.add("no-data");
        return;
      }
      drawn.push(new Chart(canvas, build(rows)));
    });
  }

  draw();
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", draw);
})();
