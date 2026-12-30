import type { AssayReport } from "../types.js";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Generates a rich, zero-CDN, self-contained interactive HTML verification report.
 * Includes an interactive SVG blast-radius graph, filterable findings explorer,
 * survived mutant diff cards, adversarial probes, and a Comprehension Gate sign-off checklist.
 */
export function formatHtmlReport(report: AssayReport): string {
  const safeJson = JSON.stringify(report).replace(/</g, "\\u003c").replace(/-->/g, "--\\>");
  const verdict = report.summary.verdict;
  const verdictColor =
    verdict === "PASS" ? "#16a34a" : verdict === "WARN" ? "#d97706" : "#dc2626";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Assay Verification Report — ${escapeHtml(report.target)}</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #1a2234;
      --border: #263249;
      --text: #e6edf7;
      --muted: #8fa1bf;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #38bdf8;
      --ok: #22c55e;
      --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      line-height: 1.5;
    }
    .wrap {
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 22px 24px;
      background: linear-gradient(135deg, #131b2e 0%, #0f1625 100%);
      border: 1px solid var(--border);
      border-radius: 16px;
      margin-bottom: 20px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .logo {
      width: 42px;
      height: 42px;
      border-radius: 10px;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      display: grid;
      place-items: center;
      font-weight: 800;
      color: #08101c;
      font-size: 20px;
    }
    h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
    .subtitle { color: var(--muted); font-size: 13px; margin-top: 2px; font-family: var(--font-mono); }
    .verdict-box {
      display: flex;
      align-items: center;
      gap: 18px;
    }
    .pill {
      padding: 6px 14px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 13px;
      letter-spacing: 0.06em;
      background: ${verdictColor}22;
      color: ${verdictColor};
      border: 1px solid ${verdictColor}88;
    }
    .score-ring {
      position: relative;
      width: 64px;
      height: 64px;
    }
    .score-ring svg { transform: rotate(-90deg); }
    .score-ring .val {
      position: absolute;
      inset: 0;
      display: grid;
      place-items: center;
      font-weight: 800;
      font-size: 18px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
      margin-bottom: 22px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
    }
    .kpi .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
    .kpi .num { font-size: 26px; font-weight: 700; margin-top: 4px; }
    .kpi .sub { color: var(--muted); font-size: 12px; margin-top: 2px; }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 18px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
    }
    .tab-btn {
      background: var(--surface);
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s;
    }
    .tab-btn:hover { color: var(--text); border-color: var(--accent); }
    .tab-btn.active {
      background: var(--accent);
      color: #07111e;
      border-color: var(--accent);
    }
    .panel { display: none; }
    .panel.active { display: block; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
      margin-bottom: 12px;
    }
    .card-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .sev {
      font-size: 11px;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 6px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .sev-critical { background: #ef444433; color: #fca5a5; border: 1px solid #ef444488; }
    .sev-high { background: #f9731633; color: #fdba74; border: 1px solid #f9731688; }
    .sev-medium { background: #eab30828; color: #fde047; border: 1px solid #eab30877; }
    .sev-low, .sev-info { background: #38bdf822; color: #7dd3fc; border: 1px solid #38bdf866; }
    .loc { font-family: var(--font-mono); font-size: 13px; color: var(--accent); }
    .rule-id { font-family: var(--font-mono); font-size: 12px; color: var(--muted); }
    pre.code {
      margin: 8px 0 0;
      padding: 10px 12px;
      border-radius: 8px;
      background: #080c14;
      border: 1px solid #1e293b;
      font-family: var(--font-mono);
      font-size: 12px;
      overflow-x: auto;
      color: #cbd5e1;
    }
    .diff-minus { color: #fca5a5; }
    .diff-plus { color: #86efac; }
    .fix { margin-top: 8px; font-size: 13px; color: #86efac; }
    .muted { color: var(--muted); font-size: 13px; }
    .graph-wrap {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      overflow-x: auto;
    }
    .legend {
      display: flex;
      gap: 16px;
      flex-wrap: wrap;
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 12px;
    }
    .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }
    .checklist-item {
      display: flex;
      gap: 12px;
      align-items: flex-start;
      padding: 14px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 10px;
      cursor: pointer;
    }
    .checklist-item.checked {
      opacity: 0.65;
      border-color: #22c55e66;
    }
    .checklist-item input { margin-top: 4px; width: 16px; height: 16px; accent-color: var(--ok); }
    .progress-bar {
      height: 8px;
      background: var(--surface-2);
      border-radius: 999px;
      overflow: hidden;
      margin: 10px 0 16px;
    }
    .progress-fill {
      height: 100%;
      background: linear-gradient(90deg, var(--accent), var(--ok));
      width: 0%;
      transition: width 0.2s ease;
    }
    .btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn:hover { border-color: var(--accent); }
    .filter-row {
      display: flex;
      gap: 8px;
      margin-bottom: 14px;
      flex-wrap: wrap;
    }
    .empty {
      padding: 28px;
      text-align: center;
      color: var(--muted);
      background: var(--surface);
      border: 1px dashed var(--border);
      border-radius: 12px;
    }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
    .chip {
      font-size: 11px;
      font-family: var(--font-mono);
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--accent);
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div class="logo">A</div>
        <div>
          <h1>Assay Verification Report</h1>
          <div class="subtitle">${escapeHtml(report.target)} &middot; ${escapeHtml(report.timestamp)}</div>
        </div>
      </div>
      <div class="verdict-box">
        <div class="pill">${verdict}</div>
        <div class="score-ring" title="Confidence Score: ${report.summary.score}/100">
          <svg width="64" height="64" viewBox="0 0 64 64">
            <circle cx="32" cy="32" r="27" fill="none" stroke="#1e293b" stroke-width="6" />
            <circle cx="32" cy="32" r="27" fill="none" stroke="${verdictColor}" stroke-width="6"
              stroke-dasharray="${Math.round((report.summary.score / 100) * 169.6)} 169.6" stroke-linecap="round" />
          </svg>
          <div class="val">${report.summary.grade}</div>
        </div>
      </div>
    </header>

    <div class="kpi-grid" id="kpis"></div>

    <div class="tabs" id="tabs"></div>

    <section id="panel-checklist" class="panel active"></section>
    <section id="panel-guardrails" class="panel"></section>
    <section id="panel-assumptions" class="panel"></section>
    <section id="panel-blast" class="panel"></section>
    <section id="panel-api" class="panel"></section>
    <section id="panel-redteam" class="panel"></section>
    <section id="panel-spec" class="panel"></section>
  </div>

  <script>
    const REPORT = ${safeJson};

    const esc = (s) => String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

    // 1. KPIs
    const kpiData = [
      { label: "Confidence Score", num: REPORT.summary.score + "/100", sub: "Grade " + REPORT.summary.grade },
      { label: "Blocking Issues", num: REPORT.summary.blockingViolations, sub: REPORT.summary.totalViolations + " guardrail findings" },
      { label: "Silent Assumptions", num: REPORT.summary.totalAssumptions, sub: "AST + semantic checks" },
      { label: "API Breakages", num: REPORT.summary.totalApiBreakages, sub: "Exported contract diffs" },
      { label: "Blast Radius", num: REPORT.summary.blastRadiusFiles, sub: "+" + REPORT.blastRadius.totalAdditions + " / -" + REPORT.blastRadius.totalDeletions + " lines" },
      { label: "Mutation Score", num: REPORT.summary.mutationScore === null ? "—" : REPORT.summary.mutationScore + "%", sub: REPORT.mutation ? (REPORT.mutation.killed + "/" + REPORT.mutation.totalMutants + " killed") : "Run with --redteam" }
    ];
    document.getElementById("kpis").innerHTML = kpiData.map(k =>
      '<div class="kpi"><div class="label">' + esc(k.label) + '</div><div class="num">' + esc(k.num) + '</div><div class="sub">' + esc(k.sub) + '</div></div>'
    ).join("");

    // 2. Tabs
    const tabDefs = [
      { id: "checklist", label: "Comprehension Gate (" + REPORT.comprehensionChecklist.length + ")" },
      { id: "guardrails", label: "Guardrails (" + REPORT.guardrails.length + ")" },
      { id: "assumptions", label: "Silent Assumptions (" + REPORT.assumptions.length + ")" },
      { id: "blast", label: "Blast Radius (" + REPORT.blastRadius.nodes.length + ")" },
      { id: "api", label: "API Contracts (" + REPORT.apiBreakages.length + ")" },
      { id: "redteam", label: "Red-Team & Mutants (" + (REPORT.mutation ? REPORT.mutation.totalMutants : 0) + ")" },
      { id: "spec", label: "Spec Audit (" + (REPORT.specAudit ? REPORT.specAudit.mismatches.length : 0) + ")" }
    ];
    const tabsEl = document.getElementById("tabs");
    tabsEl.innerHTML = tabDefs.map((t, i) =>
      '<button class="tab-btn' + (i === 0 ? ' active' : '') + '" data-tab="' + t.id + '">' + esc(t.label) + '</button>'
    ).join("");
    tabsEl.addEventListener("click", (e) => {
      const btn = e.target.closest(".tab-btn");
      if (!btn) return;
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("panel-" + btn.dataset.tab).classList.add("active");
    });

    // 3. Comprehension Gate Checklist
    const checkedState = new Set();
    function renderChecklist() {
      const el = document.getElementById("panel-checklist");
      if (REPORT.comprehensionChecklist.length === 0) {
        el.innerHTML = '<div class="empty">No comprehension gate items required — diff looks clean.</div>';
        return;
      }
      const pct = Math.round((checkedState.size / REPORT.comprehensionChecklist.length) * 100);
      el.innerHTML =
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">' +
          '<div><strong>Human Comprehension Sign-Off</strong> <span class="muted">(' + checkedState.size + '/' + REPORT.comprehensionChecklist.length + ' verified)</span></div>' +
          '<button class="btn" id="copy-signoff">Copy PR Sign-off Markdown</button>' +
        '</div>' +
        '<div class="progress-bar"><div class="progress-fill" style="width:' + pct + '%"></div></div>' +
        REPORT.comprehensionChecklist.map(item => {
          const isChecked = checkedState.has(item.id);
          const sevCls = item.priority === "must-verify" ? "sev-critical" : item.priority === "should-verify" ? "sev-medium" : "sev-info";
          return '<label class="checklist-item' + (isChecked ? ' checked' : '') + '">' +
            '<input type="checkbox" data-id="' + esc(item.id) + '" ' + (isChecked ? 'checked' : '') + ' />' +
            '<div>' +
              '<div class="card-head" style="margin-bottom:4px">' +
                '<span class="sev ' + sevCls + '">' + esc(item.priority) + '</span>' +
                '<span class="rule-id">' + esc(item.category) + '</span>' +
                (item.file ? '<span class="loc">' + esc(item.file) + (item.line ? ':' + item.line : '') + '</span>' : '') +
              '</div>' +
              '<div><strong>' + esc(item.question) + '</strong></div>' +
              '<div class="muted" style="margin-top:4px">' + esc(item.evidence) + '</div>' +
            '</div>' +
          '</label>';
        }).join("");

      el.querySelectorAll('input[type="checkbox"]').forEach(cb => {
        cb.addEventListener("change", () => {
          if (cb.checked) checkedState.add(cb.dataset.id);
          else checkedState.delete(cb.dataset.id);
          renderChecklist();
        });
      });
      const copyBtn = document.getElementById("copy-signoff");
      if (copyBtn) {
        copyBtn.addEventListener("click", () => {
          const NL = String.fromCharCode(10);
          const md = "### Assay Comprehension Sign-Off (" + checkedState.size + "/" + REPORT.comprehensionChecklist.length + ")" + NL +
            REPORT.comprehensionChecklist.map(i => "- [" + (checkedState.has(i.id) ? "x" : " ") + "] **" + i.category + "**: " + i.question).join(NL);
          navigator.clipboard?.writeText(md);
          copyBtn.textContent = "Copied!";
          setTimeout(() => (copyBtn.textContent = "Copy PR Sign-off Markdown"), 1500);
        });
      }
    }
    renderChecklist();

    // 4. Guardrails Panel
    function renderGuardrails(filterSev = "all") {
      const el = document.getElementById("panel-guardrails");
      if (REPORT.guardrails.length === 0) {
        el.innerHTML = '<div class="empty">All executable guardrails passed.</div>';
        return;
      }
      const list = filterSev === "all" ? REPORT.guardrails : REPORT.guardrails.filter(g => g.severity === filterSev);
      el.innerHTML =
        '<div class="filter-row">' +
          ["all", "critical", "high", "medium", "low"].map(s =>
            '<button class="btn" style="' + (filterSev === s ? 'border-color:var(--accent);color:var(--accent)' : '') + '" data-f="' + s + '">' + s.toUpperCase() + '</button>'
          ).join("") +
        '</div>' +
        (list.length === 0 ? '<div class="empty">No violations at this severity.</div>' : list.map(v =>
          '<div class="card">' +
            '<div class="card-head">' +
              '<span class="sev sev-' + esc(v.severity) + '">' + esc(v.severity) + '</span>' +
              '<span class="loc">' + esc(v.file) + ':' + v.line + '</span>' +
              '<span class="rule-id">' + esc(v.ruleId) + ' (' + esc(v.ruleType) + ')</span>' +
            '</div>' +
            '<div>' + esc(v.message) + '</div>' +
            (v.snippet ? '<pre class="code">' + esc(v.snippet) + '</pre>' : '') +
            (v.remediation ? '<div class="fix">Fix: ' + esc(v.remediation) + '</div>' : '') +
          '</div>'
        ).join(""));

      el.querySelectorAll("[data-f]").forEach(btn =>
        btn.addEventListener("click", () => renderGuardrails(btn.dataset.f))
      );
    }
    renderGuardrails();

    // 5. Assumptions Panel
    document.getElementById("panel-assumptions").innerHTML = REPORT.assumptions.length === 0
      ? '<div class="empty">No implicit assumptions flagged in this diff.</div>'
      : REPORT.assumptions.map(a =>
          '<div class="card">' +
            '<div class="card-head">' +
              '<span class="sev sev-' + esc(a.severity) + '">' + esc(a.severity) + '</span>' +
              '<span class="rule-id">' + esc(a.category) + ' &middot; ' + esc(a.source) + '</span>' +
              '<span class="loc">' + esc(a.file) + ':' + a.line + '</span>' +
            '</div>' +
            '<div><strong>' + esc(a.title) + '</strong></div>' +
            '<div style="margin-top:6px"><span style="color:#fde047">Assumes:</span> ' + esc(a.assumption) + '</div>' +
            '<div class="muted" style="margin-top:4px">Failure mode: ' + esc(a.failureMode) + '</div>' +
            (a.snippet ? '<pre class="code">' + esc(a.snippet) + '</pre>' : '') +
          '</div>'
        ).join("");

    // 6. Interactive SVG Blast-Radius Graph
    (function renderBlast() {
      const el = document.getElementById("panel-blast");
      const nodes = REPORT.blastRadius.nodes;
      const edges = REPORT.blastRadius.edges;
      const effects = Object.entries(REPORT.blastRadius.touchedSideEffects).filter(([, arr]) => arr.length > 0);

      // Lay out nodes in columns by depth
      const byDepth = new Map();
      for (const n of nodes) {
        if (!byDepth.has(n.depth)) byDepth.set(n.depth, []);
        byDepth.get(n.depth).push(n);
      }
      const depths = Array.from(byDepth.keys()).sort((a, b) => a - b);
      const colW = 260;
      const rowH = 54;
      const maxRows = Math.max(1, ...Array.from(byDepth.values()).map(v => v.length));
      const svgW = Math.max(760, depths.length * colW + 140);
      const svgH = Math.max(220, maxRows * rowH + 60);

      const pos = new Map();
      depths.forEach((d, ci) => {
        const col = byDepth.get(d);
        col.forEach((n, ri) => {
          pos.set(n.file, { x: 40 + ci * colW, y: 36 + ri * rowH });
        });
      });

      const edgeSvg = edges.map((e, idx) => {
        const pFrom = pos.get(e.from);
        const pTo = pos.get(e.to);
        if (!pFrom || !pTo) return "";
        if (pFrom.x === pTo.x) {
          const x = pTo.x + 210;
          const y1 = pTo.y + 18;
          const y2 = pFrom.y + 18;
          const arc = 42 + (idx % 4) * 20;
          return '<path d="M ' + x + ' ' + y1 + ' C ' + (x + arc) + ' ' + y1 + ', ' + (x + arc) + ' ' + y2 + ', ' + x + ' ' + y2 + '" fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#arrow)" />';
        }
        const x1 = pTo.x + 210, y1 = pTo.y + 18;
        const x2 = pFrom.x, y2 = pFrom.y + 18;
        const mx = (x1 + x2) / 2;
        return '<path d="M ' + x1 + ' ' + y1 + ' C ' + mx + ' ' + y1 + ', ' + mx + ' ' + y2 + ', ' + x2 + ' ' + y2 + '" fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#arrow)" />';
      }).join("");

      const nodeSvg = nodes.map(n => {
        const p = pos.get(n.file);
        const fill = n.role === "changed" ? "#ef444428" : n.role === "direct-dependent" ? "#f9731628" : "#38bdf822";
        const stroke = n.role === "changed" ? "#ef4444" : n.role === "direct-dependent" ? "#f97316" : "#38bdf8";
        const shortName = n.file.length > 26 ? "…" + n.file.slice(-25) : n.file;
        return '<g class="gnode" data-file="' + esc(n.file) + '" style="cursor:pointer">' +
          '<rect x="' + p.x + '" y="' + p.y + '" width="210" height="36" rx="8" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.5" />' +
          '<text x="' + (p.x + 10) + '" y="' + (p.y + 22) + '" fill="#e6edf7" font-size="11" font-family="monospace">' + esc(shortName) + '</text>' +
          (n.isEntrypoint ? '<circle cx="' + (p.x + 198) + '" cy="' + (p.y + 10) + '" r="4" fill="#fde047"><title>Entrypoint</title></circle>' : '') +
        '</g>';
      }).join("");

      const warningsHtml = REPORT.blastRadius.circularTestWarnings.map(w =>
        '<div class="card"><div class="card-head"><span class="sev sev-' + esc(w.severity) + '">' + esc(w.severity) + '</span><span class="loc">' + esc(w.file) + '</span><span class="rule-id">' + esc(w.kind) + '</span></div><div>' + esc(w.message) + '</div></div>'
      ).join("");

      el.innerHTML =
        '<div class="graph-wrap">' +
          '<div class="legend">' +
            '<span><span class="dot" style="background:#ef4444"></span>Changed File</span>' +
            '<span><span class="dot" style="background:#f97316"></span>Direct Dependent</span>' +
            '<span><span class="dot" style="background:#38bdf8"></span>Transitive Dependent</span>' +
            '<span><span class="dot" style="background:#fde047"></span>Entrypoint / Route</span>' +
          '</div>' +
          (nodes.length === 0 ? '<div class="empty">No files in blast radius.</div>' :
            '<svg width="' + svgW + '" height="' + svgH + '" viewBox="0 0 ' + svgW + ' ' + svgH + '">' +
              '<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>' +
              edgeSvg + nodeSvg +
            '</svg>') +
          '<div id="node-detail" class="muted" style="margin-top:10px">Click a node to inspect its side effects and dependents.</div>' +
        '</div>' +
        (effects.length > 0 ? '<div class="card" style="margin-top:14px"><strong>Touched Side Effects</strong><div class="chips">' +
          effects.map(([k, arr]) => '<span class="chip">' + esc(k) + ' (' + arr.length + ')</span>').join("") +
        '</div></div>' : '') +
        (warningsHtml ? '<div style="margin-top:14px"><h3>Verification Integrity Warnings</h3>' + warningsHtml + '</div>' : '');

      el.querySelectorAll(".gnode").forEach(g => {
        g.addEventListener("click", () => {
          const f = g.dataset.file;
          const n = nodes.find(x => x.file === f);
          const detail = document.getElementById("node-detail");
          if (n && detail) {
            detail.innerHTML = '<strong>' + esc(n.file) + '</strong> &middot; role: <code>' + esc(n.role) + '</code> &middot; side effects: ' + (n.sideEffects.length ? n.sideEffects.map(esc).join(", ") : "none");
          }
        });
      });
    })();

    // 7. API Contracts Panel
    document.getElementById("panel-api").innerHTML = REPORT.apiBreakages.length === 0
      ? '<div class="empty">No breaking API or exported contract changes detected.</div>'
      : REPORT.apiBreakages.map(b =>
          '<div class="card">' +
            '<div class="card-head">' +
              '<span class="sev sev-' + esc(b.severity) + '">' + esc(b.severity) + '</span>' +
              '<span class="loc">' + esc(b.file) + ':' + b.line + '</span>' +
              '<span class="rule-id">' + esc(b.kind) + '</span>' +
            '</div>' +
            '<div>' + esc(b.message) + '</div>' +
            '<pre class="code"><span class="diff-minus">- ' + esc(b.before) + '</span>' + String.fromCharCode(10) + '<span class="diff-plus">+ ' + esc(b.after) + '</span></pre>' +
          '</div>'
        ).join("");

    // 8. Red-Team & Mutation Panel
    (function renderRedteam() {
      const el = document.getElementById("panel-redteam");
      if (!REPORT.mutation) {
        el.innerHTML = '<div class="empty">Mutation testing was not run. Re-run with <code>assay check --redteam</code> or <code>assay redteam</code>.</div>';
        return;
      }
      const m = REPORT.mutation;
      const survived = m.results.filter(r => r.status === "survived");
      const killed = m.results.filter(r => r.status === "killed" || r.status === "timeout");
      el.innerHTML =
        (m.skippedReason ? '<div class="card">' + esc(m.skippedReason) + '</div>' :
          '<div class="card"><strong>Mutation Score: ' + m.mutationScore + '%</strong> &middot; ' + m.killed + ' killed, ' + m.survived + ' survived, ' + m.timedOut + ' timed out using <code>' + esc(m.testCommand) + '</code></div>') +
        (survived.length > 0 ? '<h3>Survived Mutants (Concrete Proof of Untested Logic)</h3>' + survived.map(s =>
          '<div class="card">' +
            '<div class="card-head"><span class="sev sev-critical">SURVIVED</span><span class="loc">' + esc(s.mutant.file) + ':' + s.mutant.line + '</span><span class="rule-id">' + esc(s.mutant.operator) + '</span></div>' +
            '<div>' + esc(s.mutant.description) + '</div>' +
            '<pre class="code"><span class="diff-minus">- ' + esc(s.mutant.original) + '</span>' + String.fromCharCode(10) + '<span class="diff-plus">+ ' + esc(s.mutant.mutated) + '</span></pre>' +
          '</div>'
        ).join("") : '') +
        (killed.length > 0 ? '<details class="card"><summary style="cursor:pointer"><strong>Killed Mutants (' + killed.length + ')</strong> — verified caught by test suite</summary>' +
          killed.map(k => '<div class="muted" style="margin-top:8px">✓ <code>' + esc(k.mutant.file) + ':' + k.mutant.line + '</code> [' + esc(k.mutant.operator) + '] ' + esc(k.mutant.original) + ' → ' + esc(k.mutant.mutated) + ' (' + k.durationMs + 'ms)</div>').join("") +
        '</details>' : '') +
        (m.probes.length > 0 ? '<h3>Adversarial Edge-Case Probes (' + m.probes.length + ')</h3>' + m.probes.map(p =>
          '<div class="card">' +
            '<div class="card-head"><span class="sev sev-info">' + esc(p.source) + '</span><span class="loc">' + esc(p.file) + ' :: ' + esc(p.symbol) + '</span></div>' +
            '<div>' + esc(p.description) + '</div>' +
            '<pre class="code">' + esc(p.suggestedTestCode) + '</pre>' +
          '</div>'
        ).join("") : '');
    })();

    // 9. Spec Audit Panel
    (function renderSpec() {
      const el = document.getElementById("panel-spec");
      if (!REPORT.specAudit) {
        el.innerHTML = '<div class="empty">Hybrid LLM spec audit not enabled. Pass <code>--spec path/to/spec.md --llm openai|anthropic|gemini|ollama</code>.</div>';
        return;
      }
      const s = REPORT.specAudit;
      el.innerHTML =
        '<div class="card"><strong>' + esc(s.provider) + ' / ' + esc(s.model) + '</strong><p style="margin:6px 0 0">' + esc(s.summary) + '</p>' +
          (s.error ? '<p style="color:var(--crit)">Error: ' + esc(s.error) + '</p>' : '') +
        '</div>' +
        (s.mismatches.length === 0 ? '<div class="empty">No spec-vs-diff mismatches reported.</div>' : s.mismatches.map(m =>
          '<div class="card">' +
            '<div class="card-head"><span class="sev sev-' + esc(m.severity) + '">' + esc(m.severity) + '</span><span class="rule-id">' + esc(m.kind) + '</span></div>' +
            '<div><strong>' + esc(m.requirement) + '</strong></div>' +
            '<div class="muted" style="margin-top:4px">' + esc(m.detail) + '</div>' +
          '</div>'
        ).join(""));
    })();
  </script>
</body>
</html>`;
}
