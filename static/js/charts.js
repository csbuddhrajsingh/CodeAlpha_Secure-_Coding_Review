/* SentinelAudit — Lightweight Offline SVG Charting Engine
   Renders crisp, responsive donut, bar, trend-line, and score-gauge charts
   with zero external CDN dependencies and strict CSP compliance.
*/

(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SEV_COLORS = {
    Critical: "#f43f5e",
    High: "#fb923c",
    Medium: "#facc15",
    Low: "#38bdf8",
    Informational: "#94a3b8",
  };

  function el(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => node.setAttribute(k, String(attrs[k])));
    }
    if (text !== undefined) {
      node.textContent = String(text);
    }
    return node;
  }

  function renderGauge(containerId, score) {
    const root = document.getElementById(containerId);
    if (!root) return;
    root.innerHTML = "";
    const val = Math.max(0, Math.min(100, Number(score) || 0));
    const color = val >= 90 ? "#10b981" : val >= 75 ? "#38bdf8" : val >= 55 ? "#facc15" : val >= 30 ? "#fb923c" : "#f43f5e";
    const grade = val >= 90 ? "A" : val >= 75 ? "B" : val >= 55 ? "C" : val >= 30 ? "D" : "F";
    const radius = 64;
    const circ = 2 * Math.PI * radius;
    const dashOffset = circ * (1 - val / 100);

    const svg = el("svg", { viewBox: "0 0 180 180", width: "178", height: "178" });
    svg.appendChild(
      el("circle", {
        cx: 90, cy: 90, r: radius, fill: "none",
        stroke: "rgba(148,163,184,0.16)", "stroke-width": 14,
      })
    );
    svg.appendChild(
      el("circle", {
        cx: 90, cy: 90, r: radius, fill: "none",
        stroke: color, "stroke-width": 14, "stroke-linecap": "round",
        "stroke-dasharray": circ.toFixed(2),
        "stroke-dashoffset": dashOffset.toFixed(2),
        transform: "rotate(-90 90 90)",
      })
    );
    svg.appendChild(
      el("text", {
        x: 90, y: 88, "text-anchor": "middle", fill: "#f1f5f9",
        "font-size": "32", "font-weight": "800", "font-family": "inherit",
      }, String(val))
    );
    svg.appendChild(
      el("text", {
        x: 90, y: 112, "text-anchor": "middle", fill: color,
        "font-size": "13", "font-weight": "700", "font-family": "inherit",
      }, "GRADE " + grade)
    );
    root.appendChild(svg);
  }

  function renderDonut(containerId, legendId, dataObj) {
    const root = document.getElementById(containerId);
    const legend = document.getElementById(legendId);
    if (!root) return;
    root.innerHTML = "";
    if (legend) legend.innerHTML = "";

    const entries = Object.keys(SEV_COLORS).map((k) => ({
      label: k,
      value: Number((dataObj && dataObj[k]) || 0),
      color: SEV_COLORS[k],
    }));
    const total = entries.reduce((sum, e) => sum + e.value, 0);

    const svg = el("svg", { viewBox: "0 0 180 180", width: "176", height: "176" });
    const radius = 62;
    const circ = 2 * Math.PI * radius;

    if (total === 0) {
      svg.appendChild(
        el("circle", {
          cx: 90, cy: 90, r: radius, fill: "none",
          stroke: "rgba(16,185,129,0.35)", "stroke-width": 20,
        })
      );
      svg.appendChild(
        el("text", {
          x: 90, y: 95, "text-anchor": "middle", fill: "#6ee7b7",
          "font-size": "14", "font-weight": "700",
        }, "0 Issues")
      );
    } else {
      let cumulative = 0;
      entries.forEach((e) => {
        if (e.value <= 0) return;
        const frac = e.value / total;
        const segLen = frac * circ;
        svg.appendChild(
          el("circle", {
            cx: 90, cy: 90, r: radius, fill: "none",
            stroke: e.color, "stroke-width": 22,
            "stroke-dasharray": segLen.toFixed(2) + " " + circ.toFixed(2),
            "stroke-dashoffset": (-cumulative).toFixed(2),
            transform: "rotate(-90 90 90)",
          })
        );
        cumulative += segLen;
      });
      svg.appendChild(
        el("text", {
          x: 90, y: 88, "text-anchor": "middle", fill: "#f1f5f9",
          "font-size": "26", "font-weight": "800",
        }, String(total))
      );
      svg.appendChild(
        el("text", {
          x: 90, y: 108, "text-anchor": "middle", fill: "#94a3b8",
          "font-size": "11", "font-weight": "600",
        }, "FINDINGS")
      );
    }
    root.appendChild(svg);

    if (legend) {
      entries.forEach((e) => {
        const item = document.createElement("span");
        item.className = "legend-item";
        const dot = document.createElement("span");
        dot.className = "legend-dot";
        dot.style.background = e.color;
        const txt = document.createTextNode(e.label + ": " + e.value);
        item.appendChild(dot);
        item.appendChild(txt);
        legend.appendChild(item);
      });
    }
  }

  function renderHorizontalBars(containerId, items) {
    const root = document.getElementById(containerId);
    if (!root) return;
    root.innerHTML = "";
    if (!items || !items.length) {
      const empty = document.createElement("div");
      empty.className = "text-muted";
      empty.textContent = "Run a scan to visualize category distribution.";
      root.appendChild(empty);
      return;
    }

    const maxVal = Math.max(...items.map((i) => Number(i.count) || 0), 1);
    const barH = 18;
    const gap = 14;
    const height = items.length * (barH + gap) + 12;
    const svg = el("svg", {
      viewBox: "0 0 420 " + height,
      width: "100%",
      style: "max-height:" + Math.max(height, 140) + "px",
    });

    items.forEach((item, idx) => {
      const y = idx * (barH + gap) + 6;
      const cnt = Number(item.count) || 0;
      const w = Math.max(8, (cnt / maxVal) * 200);
      const label = String(item.label || item.category || item.scanner || "");
      const clipped = label.length > 26 ? label.slice(0, 24) + ".." : label;

      svg.appendChild(
        el("text", {
          x: 2, y: y + 13, fill: "#cbd5e1", "font-size": "11.5", "font-weight": "500",
        }, clipped)
      );
      svg.appendChild(
        el("rect", {
          x: 175, y: y, width: 200, height: barH, rx: 4,
          fill: "rgba(148,163,184,0.12)",
        })
      );
      svg.appendChild(
        el("rect", {
          x: 175, y: y, width: w.toFixed(1), height: barH, rx: 4,
          fill: idx === 0 ? "#22d3ee" : idx === 1 ? "#3b82f6" : "#06b6d4",
        })
      );
      svg.appendChild(
        el("text", {
          x: 384, y: y + 13, fill: "#f1f5f9", "font-size": "11.5", "font-weight": "700",
        }, String(cnt))
      );
    });
    root.appendChild(svg);
  }

  function renderTrendLine(containerId, points) {
    const root = document.getElementById(containerId);
    if (!root) return;
    root.innerHTML = "";
    if (!points || !points.length) {
      const empty = document.createElement("div");
      empty.className = "text-muted";
      empty.textContent = "Complete scans to view security score trends.";
      root.appendChild(empty);
      return;
    }

    const w = 440;
    const h = 190;
    const padL = 34;
    const padR = 16;
    const padT = 18;
    const padB = 34;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    const svg = el("svg", { viewBox: "0 0 " + w + " " + h, width: "100%" });

    [0, 25, 50, 75, 100].forEach((tick) => {
      const y = padT + plotH * (1 - tick / 100);
      svg.appendChild(
        el("line", {
          x1: padL, y1: y, x2: w - padR, y2: y,
          stroke: "rgba(148,163,184,0.14)", "stroke-dasharray": "3 3",
        })
      );
      svg.appendChild(
        el("text", {
          x: padL - 6, y: y + 4, "text-anchor": "end", fill: "#64748b", "font-size": "10",
        }, String(tick))
      );
    });

    const stepX = points.length > 1 ? plotW / (points.length - 1) : 0;
    const coords = points.map((pt, i) => ({
      x: points.length > 1 ? padL + i * stepX : padL + plotW / 2,
      y: padT + plotH * (1 - Math.max(0, Math.min(100, Number(pt.score) || 0)) / 100),
      score: pt.score,
      label: "#" + pt.scan_id,
    }));

    if (coords.length > 1) {
      const pathD = coords.map((c, i) => (i === 0 ? "M" : "L") + c.x.toFixed(1) + "," + c.y.toFixed(1)).join(" ");
      const areaD = pathD + " L" + coords[coords.length - 1].x.toFixed(1) + "," + (padT + plotH) + " L" + coords[0].x.toFixed(1) + "," + (padT + plotH) + " Z";
      svg.appendChild(el("path", { d: areaD, fill: "rgba(34,211,238,0.12)" }));
      svg.appendChild(el("path", { d: pathD, fill: "none", stroke: "#22d3ee", "stroke-width": 2.6, "stroke-linejoin": "round" }));
    }

    coords.forEach((c) => {
      svg.appendChild(el("circle", { cx: c.x.toFixed(1), cy: c.y.toFixed(1), r: 4.5, fill: "#0f1a30", stroke: "#22d3ee", "stroke-width": 2.2 }));
      svg.appendChild(el("text", { x: c.x.toFixed(1), y: (c.y - 9).toFixed(1), "text-anchor": "middle", fill: "#f1f5f9", "font-size": "10", "font-weight": "700" }, String(c.score)));
      svg.appendChild(el("text", { x: c.x.toFixed(1), y: h - 12, "text-anchor": "middle", fill: "#94a3b8", "font-size": "10" }, c.label));
    });

    root.appendChild(svg);
  }

  document.addEventListener("DOMContentLoaded", function () {
    const dataNode = document.getElementById("dashboard-chart-data");
    if (!dataNode) return;
    let payload;
    try {
      payload = JSON.parse(dataNode.textContent || "{}");
    } catch (_err) {
      return;
    }
    renderGauge("score-gauge", payload.avg_score);
    renderDonut("severity-donut", "severity-legend", payload.severity || {});
    renderHorizontalBars(
      "category-chart",
      (payload.categories || []).map((c) => ({ label: c.category, count: c.count }))
    );
    renderTrendLine("trend-chart", payload.trend || []);
  });
})();
