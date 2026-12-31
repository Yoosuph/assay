use crate::types::AssayReport;

pub fn render_html_report(report: &AssayReport) -> String {
    let raw_json = serde_json::to_string(report).unwrap_or_else(|_| "{}".to_string());
    // Escape `</` so `</script>` inside snippets can never break the inline script tag
    let safe_json = raw_json.replace("</", "<\\/");

    let template = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Assay Verification &amp; Comprehension Report</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-alt: #19223c;
    --border: #273459;
    --text: #e7ecf8;
    --muted: #9aa7c7;
    --accent: #5eead4;
    --pass: #34d399;
    --warn: #fbbf24;
    --block: #f87171;
    --info: #60a5fa;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }
  .wrap { max-width: 1240px; margin: 0 auto; padding: 28px 24px 64px; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding: 22px 24px; background: var(--panel);
    border: 1px solid var(--border); border-radius: 14px; margin-bottom: 20px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .verdict-pill {
    font-weight: 800; letter-spacing: 0.06em; padding: 8px 16px; border-radius: 999px;
    font-size: 14px;
  }
  .verdict-PASS { background: rgba(52,211,153,0.16); color: var(--pass); border: 1px solid var(--pass); }
  .verdict-WARN { background: rgba(251,191,36,0.16); color: var(--warn); border: 1px solid var(--warn); }
  .verdict-BLOCK { background: rgba(248,113,113,0.16); color: var(--block); border: 1px solid var(--block); }
  .kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px; margin-bottom: 22px;
  }
  .kpi {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px;
  }
  .kpi .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi .val { font-size: 26px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
  .tabs {
    display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px;
    border-bottom: 1px solid var(--border); padding-bottom: 12px;
  }
  .tab-btn {
    background: var(--panel); color: var(--muted); border: 1px solid var(--border);
    padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 13px;
  }
  .tab-btn.active { background: var(--panel-alt); color: var(--accent); border-color: var(--accent); }
  .section { display: none; }
  .section.active { display: block; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px; margin-bottom: 12px;
  }
  .card-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .sev {
    font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 3px 9px;
    border-radius: 6px; font-family: var(--mono);
  }
  .sev-critical, .sev-high { background: rgba(248,113,113,0.18); color: var(--block); }
  .sev-medium { background: rgba(251,191,36,0.18); color: var(--warn); }
  .sev-low, .sev-info { background: rgba(96,165,250,0.18); color: var(--info); }
  .loc { font-family: var(--mono); font-size: 13px; color: var(--accent); }
  pre.snip {
    background: #090d1a; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; font-family: var(--mono); font-size: 12.5px; overflow-x: auto;
    color: #cbd5e1; margin: 10px 0 0;
  }
  .chk-row {
    display: flex; align-items: flex-start; gap: 12px; padding: 14px;
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 10px;
  }
  .chk-row input[type="checkbox"] { width: 18px; height: 18px; margin-top: 3px; accent-color: var(--accent); cursor: pointer; }
  .btn-export {
    background: var(--accent); color: #08101e; border: none; padding: 9px 16px;
    border-radius: 8px; font-weight: 700; cursor: pointer; font-size: 13px;
  }
  .graph-box {
    background: #090d1a; border: 1px solid var(--border); border-radius: 12px;
    padding: 16px; overflow-x: auto; margin-bottom: 14px;
  }
  .pill {
    display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 12px;
    font-family: var(--mono); background: var(--panel-alt); border: 1px solid var(--border);
    margin: 2px 4px 2px 0;
  }
  .filter-bar { display: flex; gap: 8px; margin-bottom: 14px; align-items: center; flex-wrap: wrap; }
  .filter-bar select, .filter-bar input {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 11px; font-size: 13px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div>
        <div style="font-size:21px;font-weight:800;">Assay <span style="color:var(--accent);font-family:var(--mono);font-size:14px;" id="hdr-ver"></span></div>
        <div style="color:var(--muted);font-size:13px;" id="hdr-target"></div>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:14px;">
      <div style="text-align:right;">
        <div style="font-size:12px;color:var(--muted);">RISK GRADE</div>
        <div style="font-size:20px;font-weight:800;font-family:var(--mono);" id="hdr-grade"></div>
      </div>
      <div id="hdr-verdict" class="verdict-pill"></div>
    </div>
  </header>

  <div class="kpi-grid" id="kpi-grid"></div>

  <div class="tabs" id="tabs">
    <button class="tab-btn active" data-tab="comprehension">Comprehension Gate</button>
    <button class="tab-btn" data-tab="blast">Blast Radius Graph</button>
    <button class="tab-btn" data-tab="guardrails">Guardrails</button>
    <button class="tab-btn" data-tab="assumptions">Implicit Assumptions</button>
    <button class="tab-btn" data-tab="api">API Contracts</button>
    <button class="tab-btn" data-tab="mutation">Mutation Red-Team</button>
  </div>

  <div id="sec-comprehension" class="section active"></div>
  <div id="sec-blast" class="section"></div>
  <div id="sec-guardrails" class="section"></div>
  <div id="sec-assumptions" class="section"></div>
  <div id="sec-api" class="section"></div>
  <div id="sec-mutation" class="section"></div>
</div>

<script id="assay-report-data" type="application/json">__ASSAY_JSON_PAYLOAD__</script>
<script>
(function() {
  const NL = String.fromCharCode(10);
  const report = JSON.parse(document.getElementById("assay-report-data").textContent);

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  document.getElementById("hdr-ver").textContent = "v" + report.version + " (Rust)";
  document.getElementById("hdr-target").textContent = "Target: " + report.target + "  •  Root: " + report.repoRoot;
  document.getElementById("hdr-grade").textContent = report.summary.grade + " (" + report.summary.score + "/100)";
  const vEl = document.getElementById("hdr-verdict");
  vEl.textContent = report.summary.verdict;
  vEl.className = "verdict-pill verdict-" + report.summary.verdict;

  const kpis = [
    ["Guardrail Violations", report.summary.totalViolations + " (" + report.summary.blockingViolations + " blocking)"],
    ["Implicit Assumptions", report.summary.totalAssumptions],
    ["API Breakages", report.summary.totalApiBreakages],
    ["Blast Radius", report.summary.blastRadiusFiles + " files"],
    ["Mutation Score", report.summary.mutationScore != null ? report.summary.mutationScore + "%" : "N/A"],
    ["Comprehension Gate", report.comprehensionChecklist.length + " items"]
  ];
  document.getElementById("kpi-grid").innerHTML = kpis.map(function(k) {
    return '<div class="kpi"><div class="label">' + esc(k[0]) + '</div><div class="val">' + esc(k[1]) + '</div></div>';
  }).join("");

  // Tabs
  document.querySelectorAll(".tab-btn").forEach(function(btn) {
    btn.addEventListener("click", function() {
      document.querySelectorAll(".tab-btn").forEach(function(b) { b.classList.remove("active"); });
      document.querySelectorAll(".section").forEach(function(s) { s.classList.remove("active"); });
      btn.classList.add("active");
      document.getElementById("sec-" + btn.getAttribute("data-tab")).classList.add("active");
    });
  });

  // 1. Comprehension Gate
  const chkSec = document.getElementById("sec-comprehension");
  if (!report.comprehensionChecklist.length) {
    chkSec.innerHTML = '<div class="card">No elevated Comprehension Gate sign-off items triggered for this change.</div>';
  } else {
    let html = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:10px;">' +
      '<div id="chk-progress" style="font-family:var(--mono);color:var(--muted);"></div>' +
      '<button class="btn-export" id="btn-copy-signoff">Copy PR Sign-Off Markdown</button></div>';
    report.comprehensionChecklist.forEach(function(item, i) {
      const sevCls = item.priority === "must-verify" ? "sev-critical" : (item.priority === "should-verify" ? "sev-medium" : "sev-info");
      html += '<label class="chk-row"><input type="checkbox" class="gate-cb" data-idx="' + i + '" />' +
        '<div style="flex:1;"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">' +
        '<span class="sev ' + sevCls + '">' + esc(item.priority) + '</span>' +
        '<span class="loc">' + esc(item.id) + ' • ' + esc(item.category) + '</span></div>' +
        '<div style="font-weight:600;margin-top:5px;">' + esc(item.question) + '</div>' +
        '<div style="color:var(--muted);font-size:13px;margin-top:3px;">' + esc(item.evidence) + '</div></div></label>';
    });
    chkSec.innerHTML = html;

    function updateProgress() {
      const cbs = chkSec.querySelectorAll(".gate-cb");
      let checked = 0;
      cbs.forEach(function(c) { if (c.checked) checked++; });
      document.getElementById("chk-progress").textContent = checked + " / " + cbs.length + " Comprehension Gate items verified";
    }
    chkSec.querySelectorAll(".gate-cb").forEach(function(c) { c.addEventListener("change", updateProgress); });
    updateProgress();

    document.getElementById("btn-copy-signoff").addEventListener("click", function() {
      const cbs = chkSec.querySelectorAll(".gate-cb");
      const lines = ["### Assay Comprehension Gate Sign-Off (" + report.summary.verdict + " — Grade " + report.summary.grade + ")"];
      report.comprehensionChecklist.forEach(function(item, idx) {
        const mark = cbs[idx] && cbs[idx].checked ? "x" : " ";
        lines.push("- [" + mark + "] **" + item.id + "** (" + item.category + "): " + item.question);
      });
      const md = lines.join(NL);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(md);
        document.getElementById("btn-copy-signoff").textContent = "Copied Markdown!";
        setTimeout(function() { document.getElementById("btn-copy-signoff").textContent = "Copy PR Sign-Off Markdown"; }, 1800);
      }
    });
  }

  // 2. Blast Radius SVG Graph
  const br = report.blastRadius;
  const blastSec = document.getElementById("sec-blast");
  const nodes = (br.nodes || []).slice(0, 36);
  const byDepth = {};
  let maxDepth = 0;
  nodes.forEach(function(n) {
    const d = Math.min(n.depth || 0, 4);
    if (d > maxDepth) maxDepth = d;
    if (!byDepth[d]) byDepth[d] = [];
    byDepth[d].push(n);
  });
  const colWidth = 250;
  const rowHeight = 52;
  let maxRows = 1;
  Object.keys(byDepth).forEach(function(d) { if (byDepth[d].length > maxRows) maxRows = byDepth[d].length; });
  const svgW = Math.max(680, (maxDepth + 1) * colWidth + 80);
  const svgH = Math.max(200, maxRows * rowHeight + 60);
  const pos = {};
  Object.keys(byDepth).forEach(function(d) {
    byDepth[d].forEach(function(n, idx) {
      pos[n.file] = { x: 40 + Number(d) * colWidth, y: 36 + idx * rowHeight };
    });
  });
  let svg = '<svg width="' + svgW + '" height="' + svgH + '" xmlns="http://www.w3.org/2000/svg">';
  (br.edges || []).forEach(function(e) {
    const a = pos[e.to];
    const b = pos[e.from];
    if (a && b) {
      const x1 = a.x + 190, y1 = a.y + 16, x2 = b.x, y2 = b.y + 16;
      const cx = (x1 + x2) / 2;
      svg += '<path d="M' + x1 + ',' + y1 + ' C' + cx + ',' + y1 + ' ' + cx + ',' + y2 + ' ' + x2 + ',' + y2 + '" stroke="#3b4d7e" stroke-width="1.6" fill="none" />';
    }
  });
  nodes.forEach(function(n) {
    const p = pos[n.file];
    if (!p) return;
    const stroke = n.depth === 0 ? "#f87171" : (n.isEntrypoint ? "#5eead4" : "#60a5fa");
    const shortName = n.file.length > 25 ? "…" + n.file.slice(-24) : n.file;
    svg += '<g transform="translate(' + p.x + ',' + p.y + ')">' +
      '<rect width="190" height="32" rx="7" fill="#131a2e" stroke="' + stroke + '" stroke-width="1.5" />' +
      '<text x="10" y="20" fill="#e7ecf8" font-family="monospace" font-size="11.5">' + esc(shortName) + '</text></g>';
  });
  svg += "</svg>";

  const sePills = Object.keys(br.touchedSideEffects || {}).filter(function(k) {
    return br.touchedSideEffects[k] && br.touchedSideEffects[k].length > 0;
  }).map(function(k) {
    return '<span class="pill">' + esc(k) + ' (' + br.touchedSideEffects[k].length + ')</span>';
  }).join("");

  blastSec.innerHTML = '<div class="graph-box">' + svg + '</div>' +
    '<div class="card"><strong>Touched Side Effects:</strong> ' + (sePills || '<span style="color:var(--muted);">None</span>') + '</div>';

  // 3. Guardrails with severity filter
  const gSec = document.getElementById("sec-guardrails");
  function renderGuardrails(filterSev) {
    const list = (report.guardrails || []).filter(function(g) {
      return !filterSev || filterSev === "all" || g.severity === filterSev;
    });
    if (!list.length) {
      return '<div class="card">No guardrail violations match the current filter.</div>';
    }
    return list.map(function(g) {
      return '<div class="card"><div class="card-head"><span class="sev sev-' + esc(g.severity) + '">' + esc(g.severity) + '</span>' +
        '<span class="loc">' + esc(g.file) + ':' + g.line + ' (' + esc(g.ruleId) + ')</span></div>' +
        '<div style="margin-top:8px;font-weight:600;">' + esc(g.message) + '</div>' +
        (g.snippet ? '<pre class="snip">' + esc(g.snippet) + '</pre>' : '') +
        (g.remediation ? '<div style="margin-top:8px;font-size:13px;color:var(--accent);">Fix: ' + esc(g.remediation) + '</div>' : '') +
        '</div>';
    }).join("");
  }
  gSec.innerHTML = '<div class="filter-bar"><label style="font-size:13px;color:var(--muted);">Severity:</label>' +
    '<select id="g-sev-filter"><option value="all">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>' +
    '<div id="g-list">' + renderGuardrails("all") + '</div>';
  document.getElementById("g-sev-filter").addEventListener("change", function(e) {
    document.getElementById("g-list").innerHTML = renderGuardrails(e.target.value);
  });

  // 4. Assumptions
  const aSec = document.getElementById("sec-assumptions");
  if (!(report.assumptions || []).length) {
    aSec.innerHTML = '<div class="card">No implicit AI assumptions flagged.</div>';
  } else {
    aSec.innerHTML = report.assumptions.map(function(a) {
      return '<div class="card"><div class="card-head"><span class="sev sev-' + esc(a.severity) + '">' + esc(a.severity) + ' • ' + esc(a.category) + '</span>' +
        '<span class="loc">' + esc(a.file) + ':' + a.line + '</span></div>' +
        '<div style="margin-top:8px;font-weight:700;">' + esc(a.title) + '</div>' +
        '<div style="margin-top:4px;font-size:13.5px;"><strong>Assumes:</strong> ' + esc(a.assumption) + '</div>' +
        '<div style="margin-top:3px;font-size:13.5px;color:var(--warn);"><strong>Breaks when:</strong> ' + esc(a.failureMode) + '</div>' +
        (a.snippet ? '<pre class="snip">' + esc(a.snippet) + '</pre>' : '') + '</div>';
    }).join("");
  }

  // 5. API Breakages
  const apiSec = document.getElementById("sec-api");
  if (!(report.apiBreakages || []).length) {
    apiSec.innerHTML = '<div class="card">No breaking API contract changes detected.</div>';
  } else {
    apiSec.innerHTML = report.apiBreakages.map(function(b) {
      return '<div class="card"><div class="card-head"><span class="sev sev-' + esc(b.severity) + '">' + esc(b.severity) + ' • ' + esc(b.kind) + '</span>' +
        '<span class="loc">' + esc(b.file) + ':' + b.line + '</span></div>' +
        '<div style="margin-top:8px;font-weight:600;">' + esc(b.message) + '</div>' +
        '<pre class="snip">- ' + esc(b.before) + NL + '+ ' + esc(b.after) + '</pre></div>';
    }).join("");
  }

  // 6. Mutation Red-Team
  const mutSec = document.getElementById("sec-mutation");
  if (!report.mutation) {
    mutSec.innerHTML = '<div class="card">Mutation red-teaming was not enabled for this run (pass <code>--redteam</code> or run <code>assay redteam</code>).</div>';
  } else if (report.mutation.skippedReason) {
    mutSec.innerHTML = '<div class="card">Skipped: ' + esc(report.mutation.skippedReason) + '</div>';
  } else {
    const m = report.mutation;
    let mHtml = '<div class="card"><strong>Mutation Score: ' + m.mutationScore + '%</strong> (' + m.killed + ' killed, ' + m.survived + ' survived, ' + m.timedOut + ' timeout) via <code>' + esc(m.testCommand) + '</code></div>';
    (m.results || []).forEach(function(r) {
      const badge = r.status === "survived" ? "sev-critical" : "sev-info";
      mHtml += '<div class="card"><div class="card-head"><span class="sev ' + badge + '">' + esc(r.status) + '</span>' +
        '<span class="loc">' + esc(r.mutant.id) + ' • ' + esc(r.mutant.file) + ':' + r.mutant.line + '</span></div>' +
        '<div style="margin-top:6px;">' + esc(r.mutant.description) + '</div>' +
        '<pre class="snip">- ' + esc(r.mutant.original) + NL + '+ ' + esc(r.mutant.mutated) + '</pre></div>';
    });
    mutSec.innerHTML = mHtml;
  }
})();
</script>
</body>
</html>"####;

    template.replace("__ASSAY_JSON_PAYLOAD__", &safe_json)
}
