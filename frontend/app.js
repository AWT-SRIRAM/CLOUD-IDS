// CLOUD-IDS Live Alert Dashboard (Cloudflare Workers + D1)
// Strictly XSS-safe DOM rendering (createElement / textContent only — zero innerHTML).

const SEVERITY_CLASSES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const PAGE_SIZE = 25;
const LIVE_POLL_MS = 10_000;
const LIVE_MAX_MS = 10 * 60 * 1000; // Auto-stop after 10 min to protect Workers/D1 quota
const SVG_NS = "http://www.w3.org/2000/svg";

const MITRE_RULES = [
  ["heartbleed", { id: "T1552", tactic: "Credential Access", url: "https://attack.mitre.org/techniques/T1552/" }],
  ["sql injection", { id: "T1190", tactic: "Initial Access", url: "https://attack.mitre.org/techniques/T1190/" }],
  ["web attack", { id: "T1190", tactic: "Initial Access", url: "https://attack.mitre.org/techniques/T1190/" }],
  ["xss", { id: "T1190", tactic: "Initial Access", url: "https://attack.mitre.org/techniques/T1190/" }],
  ["ddos", { id: "T1498", tactic: "Impact", url: "https://attack.mitre.org/techniques/T1498/" }],
  ["dos", { id: "T1498", tactic: "Impact", url: "https://attack.mitre.org/techniques/T1498/" }],
  ["portscan", { id: "T1046", tactic: "Discovery", url: "https://attack.mitre.org/techniques/T1046/" }],
  ["brute force", { id: "T1110", tactic: "Credential Access", url: "https://attack.mitre.org/techniques/T1110/" }],
  ["patator", { id: "T1110", tactic: "Credential Access", url: "https://attack.mitre.org/techniques/T1110/" }],
  ["bot", { id: "T1071", tactic: "Command and Control", url: "https://attack.mitre.org/techniques/T1071/" }],
  ["infiltration", { id: "T1021", tactic: "Lateral Movement", url: "https://attack.mitre.org/techniques/T1021/" }],
];

const ANALYST_KEY_STORAGE = "cloud-ids-analyst-key";
const VERDICT_LABELS = {
  confirmed_tp: { text: "Confirmed Attack", cls: "verdict-tp" },
  false_positive: { text: "False Positive", cls: "verdict-fp" },
  needs_review: { text: "Needs Review", cls: "verdict-nr" },
};

const PLAYBOOKS = {
  T1498: {
    title: "Network Denial of Service (DoS / DDoS)",
    escalation: "L2 Immediate",
    steps: [
      "Check edge firewall, load balancer, and reverse-proxy logs for connection spikes or stalled HTTP sessions.",
      "Confirm whether traffic matches scheduled load testing before blocking.",
      "Apply rate limiting, tighter idle/header timeouts, or CDN DDoS mitigation if abnormal traffic persists.",
    ],
  },
  T1046: {
    title: "Network Service Discovery (PortScan)",
    escalation: "L1 Triage",
    steps: [
      "Review firewall deny logs to rule out authorized vulnerability scanners.",
      "Verify only intended public ports are exposed on affected subnets.",
      "Escalate to L2 if followed by brute-force, web-exploit, or lateral-movement alerts.",
    ],
  },
  T1190: {
    title: "Exploit Public-Facing Application (Web Attack)",
    escalation: "L2 Immediate",
    steps: [
      "Inspect WAF and application logs near the timestamp for SQLi, XSS, or malformed parameters.",
      "Check whether suspicious requests returned HTTP 200/500 responses.",
      "Tighten WAF rules and rotate exposed session secrets if impact is suspected.",
    ],
  },
  T1110: {
    title: "Brute Force (FTP / SSH / Auth)",
    escalation: "L2 Review",
    steps: [
      "Correlate SSH, FTP, or web auth logs for repeated failures or unexpected successes.",
      "Enforce MFA, key-only SSH, and account lockout / throttling.",
      "Reset credentials immediately if an anomalous successful login follows.",
    ],
  },
  T1071: {
    title: "Application Layer Protocol (Bot / C2)",
    escalation: "L2 Immediate",
    steps: [
      "Inspect outbound DNS, proxy, and firewall logs for periodic beaconing.",
      "Identify the originating host and check running processes or scheduled tasks.",
      "Quarantine the host if repeated C2 beacons are confirmed.",
    ],
  },
  T1021: {
    title: "Remote Services (Infiltration / Lateral Movement)",
    escalation: "L2 Immediate",
    steps: [
      "Audit RDP, SSH, SMB, and WinRM logs around the timestamp for unusual internal hops.",
      "Verify whether the source account is authorized for the target segment.",
      "Restrict east-west access and revoke compromised credentials pending review.",
    ],
  },
  T1552: {
    title: "Unsecured Credentials / Memory Exposure (Heartbleed)",
    escalation: "L2 Immediate",
    steps: [
      "Verify TLS/OpenSSL versions on exposed services against patched baselines.",
      "Inspect TLS handshake anomalies and outbound spikes near the timestamp.",
      "Patch vulnerable services, rotate TLS keys, and invalidate active sessions.",
    ],
  },
};

const state = {
  offset: 0,
  lastBatchCount: 0,
  selectedId: null,
  selectedAlert: null,
  loadedAlerts: [],
  totalAlerts: 0,
  hasLoadedOnce: false,
  seenVersions: new Map(),
  highlightedIds: new Set(),
  liveActive: false,
  liveStartedAt: 0,
  liveTimerId: null,
  liveTickId: null,
};

function getAnalystKey() {
  try {
    return (sessionStorage.getItem(ANALYST_KEY_STORAGE) || "").trim();
  } catch {
    return "";
  }
}

function setAnalystKey(key) {
  try {
    if (key) {
      sessionStorage.setItem(ANALYST_KEY_STORAGE, key);
    } else {
      sessionStorage.removeItem(ANALYST_KEY_STORAGE);
    }
  } catch {
    // Ignore sessionStorage errors in restricted contexts.
  }
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildMarkdownExport(alert) {
  const mitre = mapMitre(alert.predicted_label);
  const repeat = Number(alert.repeat_count || 1);
  const cleanReport = String(alert.report_text || "").trim().replace(/\bpending-d1\b/gi, `#${alert.id}`);
  const frontMatter = [
    "---",
    `id: ${alert.id}`,
    `created_at: "${alert.created_at || ""}"`,
    `last_seen_at: "${alert.last_seen_at || alert.created_at || ""}"`,
    `source: "${alert.source || ""}"`,
    `predicted_label: "${alert.predicted_label || ""}"`,
    `severity: "${alert.severity || ""}"`,
    `confidence: ${Number(alert.confidence || 0).toFixed(4)}`,
    `repeat_count: ${repeat}`,
    `evidence_score: ${alert.evidence_score ?? "null"}`,
    `mitre: "${mitre ? `${mitre.id} (${mitre.tactic})` : "none"}"`,
    `analyst_verdict: "${alert.analyst_verdict || "unreviewed"}"`,
    "---",
    "",
  ].join("\n");

  if (cleanReport) {
    return `${frontMatter}# Alert #${alert.id} — ${alert.predicted_label}\n\n${cleanReport}\n`;
  }
  const shapLines = (Array.isArray(alert.shap) ? alert.shap : [])
    .map((s) => `- **${s.feature}:** \`${formatFeatureValue(s.feature, s.value)}\` (${Number(s.shap_value || 0).toFixed(3)})`)
    .join("\n");
  return `${frontMatter}# Alert #${alert.id} — ${alert.predicted_label}\n\n## Key SHAP Evidence\n${shapLines || "- None"}\n`;
}

function buildHtmlExport(alert) {
  const mitre = mapMitre(alert.predicted_label);
  const repeat = Number(alert.repeat_count || 1);
  const cleanReport = String(alert.report_text || "").trim().replace(/\bpending-d1\b/gi, `#${alert.id}`);
  const shapRows = (Array.isArray(alert.shap) ? alert.shap : [])
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.feature)}</td><td>${escapeHtml(formatFeatureValue(s.feature, s.value))}</td><td>${escapeHtml(Number(s.shap_value || 0).toFixed(3))}</td><td>${escapeHtml(s.risk_effect === "increases_risk" ? "Raises risk" : "Lowers risk")}</td></tr>`
    )
    .join("");
  const verdictInfo = VERDICT_LABELS[alert.analyst_verdict];
  const playbook = mitre ? PLAYBOOKS[mitre.id] : null;
  const playbookHtml = playbook
    ? `<h2>Playbook (${escapeHtml(mitre.id)} — ${escapeHtml(playbook.escalation)})</h2><ol>${playbook.steps.map((st) => `<li>${escapeHtml(st)}</li>`).join("")}</ol>`
    : "";
  const reportHtml = cleanReport
    ? `<h2>AI Incident Report</h2><pre style="white-space:pre-wrap;font-family:inherit;background:#f8fafc;padding:12px;border-radius:8px;border:1px solid #e2e8f0">${escapeHtml(cleanReport)}</pre>`
    : "";
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>CLOUD-IDS Alert #${escapeHtml(alert.id)}</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#0f172a;line-height:1.5}
h1{margin-bottom:.25rem}table{width:100%;border-collapse:collapse;margin:.75rem 0}th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;font-size:14px}
th{background:#f1f5f9}.meta{color:#475569;font-size:14px;margin-bottom:1rem}.pill{display:inline-block;padding:2px 8px;border-radius:99px;background:#eff6ff;color:#1d4ed8;font-size:12px;font-weight:700}</style></head>
<body><h1>Alert #${escapeHtml(alert.id)} — ${escapeHtml(alert.predicted_label)}</h1>
<p class="meta"><span class="pill">${escapeHtml(alert.severity)}</span> · Confidence: ${escapeHtml(formatPct(alert.confidence))} · Repeat: ×${escapeHtml(repeat)} · Recorded: ${escapeHtml(alert.created_at || "—")} · MITRE: ${escapeHtml(mitre ? `${mitre.id} (${mitre.tactic})` : "—")} · Verdict: ${escapeHtml(verdictInfo ? verdictInfo.text : "Unreviewed")}</p>
<h2>Top SHAP Evidence</h2><table><thead><tr><th>Feature</th><th>Value</th><th>SHAP</th><th>Effect</th></tr></thead><tbody>${shapRows || '<tr><td colspan="4">None</td></tr>'}</tbody></table>
${playbookHtml}${reportHtml}<p class="meta" style="margin-top:2rem">Exported from CLOUD-IDS</p></body></html>`;
}

function updateAnalystUI(alert) {
  const key = getAnalystKey();
  const statusEl = document.getElementById("analyst-status");
  const toggleBtn = document.getElementById("analyst-unlock-toggle");
  const authRow = document.getElementById("analyst-auth-row");
  const controls = document.getElementById("analyst-controls");
  const noteInput = document.getElementById("analyst-note-input");

  if (key) {
    statusEl.textContent = "Unlocked (session)";
    toggleBtn.textContent = "Lock";
    authRow.classList.add("hidden");
    controls.classList.remove("hidden");
    if (alert && noteInput) {
      noteInput.value = String(alert.analyst_note || "");
    }
  } else {
    statusEl.textContent = "Locked (read-only)";
    toggleBtn.textContent = "Unlock Analyst Mode";
    controls.classList.add("hidden");
  }
}

function showAnalystFeedback(msg, isError) {
  const el = document.getElementById("analyst-feedback");
  if (!msg) {
    el.textContent = "";
    el.classList.add("hidden");
    return;
  }
  el.textContent = msg;
  el.className = `analyst-feedback ${isError ? "fb-err" : "fb-ok"}`;
}

function renderPlaybook(mitre) {
  const box = document.getElementById("detail-playbook");
  box.textContent = "";
  const pb = mitre ? PLAYBOOKS[mitre.id] : null;
  if (!pb) {
    box.classList.add("hidden");
    return;
  }
  const head = document.createElement("div");
  head.className = "playbook-head";
  const title = document.createElement("strong");
  title.textContent = `Playbook · ${mitre.id} — ${pb.title}`;
  const esc = document.createElement("span");
  esc.className = "playbook-esc";
  esc.textContent = pb.escalation;
  head.append(title, esc);

  const ol = document.createElement("ol");
  for (const step of pb.steps) {
    const li = document.createElement("li");
    li.textContent = step;
    ol.appendChild(li);
  }
  box.append(head, ol);
  box.classList.remove("hidden");
}

function renderTrace(trace) {
  const box = document.getElementById("detail-trace");
  box.textContent = "";
  if (!Array.isArray(trace) || trace.length === 0) {
    box.classList.add("hidden");
    return;
  }
  const title = document.createElement("div");
  title.className = "trace-title";
  title.textContent = "Pipeline Trace";
  const row = document.createElement("div");
  row.className = "trace-list";
  for (const item of trace) {
    const chip = document.createElement("span");
    const st = String(item.status || "SKIPPED").toUpperCase();
    const cls = st === "COMPLETED" ? "tr-ok" : st === "FAILED" ? "tr-err" : st === "WARN" ? "tr-warn" : "tr-skip";
    chip.className = `trace-chip ${cls}`;
    chip.textContent = `${String(item.step || "step")}: ${st}`;
    if (item.detail) chip.title = String(item.detail);
    row.appendChild(chip);
  }
  box.append(title, row);
  box.classList.remove("hidden");
}

function mapMitre(label) {
  const lower = String(label || "").toLowerCase();
  if (!lower || lower === "benign") return null;
  for (const [kw, info] of MITRE_RULES) {
    if (lower.includes(kw)) return info;
  }
  return null;
}

function setTheme(theme) {
  const valid = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", valid);
  const label = document.getElementById("theme-label");
  if (label) {
    label.textContent = valid === "dark" ? "Light" : "Dark";
  }
  try {
    localStorage.setItem("cloud-ids-theme", valid);
  } catch {
    // Ignore storage errors in private browsing.
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  setTheme(current === "dark" ? "light" : "dark");
}

function setLiveStatus(ok, text) {
  const pill = document.getElementById("live-pill");
  const label = document.getElementById("live-pill-text");
  pill.className = `live-pill ${ok === true ? "live-ok" : ok === false ? "live-err" : ""}`;
  label.textContent = text;
}

function showBanner(msg) {
  const banner = document.getElementById("status-banner");
  if (!msg) {
    banner.textContent = "";
    banner.classList.add("hidden");
    return;
  }
  banner.textContent = msg;
  banner.classList.remove("hidden");
}

function makeBadge(severity) {
  const clean = String(severity || "INFO").toUpperCase();
  const span = document.createElement("span");
  span.className = `badge sev-${SEVERITY_CLASSES.has(clean) ? clean : "INFO"}`;
  span.textContent = clean;
  return span;
}

function formatPct(value) {
  const num = Number(value);
  return Number.isFinite(num) ? `${(num * 100).toFixed(2)}%` : "—";
}

function formatNumber(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return String(value ?? "—");
  if (Math.abs(num) >= 1000) return num.toLocaleString(undefined, { maximumFractionDigits: 1 });
  if (Math.abs(num) < 1 && num !== 0) return num.toFixed(4);
  return num.toFixed(2).replace(/\.00$/, "");
}

function formatFeatureValue(featureName, value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return String(value ?? "—");
  const base = formatNumber(num);
  const name = String(featureName || "").toLowerCase();
  const isTimeUs =
    name.includes("iat") ||
    name.includes("duration") ||
    name.includes("active ") ||
    name.includes("idle ");
  if (isTimeUs && Math.abs(num) >= 1000) {
    const abs = Math.abs(num);
    if (abs >= 1_000_000) return `${base} µs (≈ ${(num / 1_000_000).toFixed(1)} s)`;
    return `${base} µs (≈ ${(num / 1_000).toFixed(1)} ms)`;
  }
  return base;
}

function normalizeShapBullet(lineText) {
  // Rewrite verbose legacy lines like:
  // "**Bwd IAT Mean:** value=51121904.0, shap_value=3.460236, direction=..., risk_effect=increases_risk"
  const m = lineText.match(
    /^\*{0,2}([^:*]+?)\*{0,2}:\*{0,2}\s*\*?\*?value=([-\d.eE+]+),\s*shap_value=([-\d.eE+]+)(?:,\s*direction=[a-z_]+)?(?:,\s*risk_effect=([a-z_]+))?/i
  );
  if (!m) return null;
  const feat = m[1].trim();
  const valText = formatFeatureValue(feat, Number(m[2]));
  const sv = Number(m[3]);
  const sign = sv >= 0 ? "+" : "";
  const effect = m[4] === "decreases_risk" ? "lowers risk" : "raises risk";
  return `**${feat}:** \`${valText}\` — ${effect} (impact \`${sign}${sv.toFixed(2)}\`)`;
}

function syncQuickPills() {
  const sev = document.getElementById("severity-select").value;
  const aiOnly = document.getElementById("llm-only-toggle").checked;
  for (const pill of document.querySelectorAll(".filter-pill")) {
    const mode = pill.getAttribute("data-pill");
    const active =
      (mode === "AI" && aiOnly) ||
      (mode === "ALL" && !aiOnly && (!sev || sev === "ALL")) ||
      (mode !== "AI" && mode !== "ALL" && !aiOnly && sev === mode);
    pill.classList.toggle("is-active", active);
  }
}

function makeSvgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function renderTimeline(timeline) {
  const wrap = document.getElementById("timeline-chart");
  wrap.textContent = "";
  if (!Array.isArray(timeline) || timeline.length === 0) {
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent = "No timeline data yet.";
    wrap.appendChild(p);
    return;
  }

  const width = 920;
  const height = 185;
  const padL = 38;
  const padR = 16;
  const padT = 14;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxTotal = Math.max(...timeline.map((d) => Number(d.total || 0)), 1);
  const yMax = Math.ceil(maxTotal * 1.15);

  const svg = makeSvgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    class: "timeline-svg",
    role: "img",
    "aria-label": "Alerts over time stacked by severity",
  });

  // Horizontal gridlines & Y ticks
  const steps = Math.min(4, yMax);
  for (let i = 0; i <= steps; i++) {
    const frac = steps === 0 ? 0 : i / steps;
    const val = Math.round(yMax * frac);
    const y = padT + plotH - frac * plotH;
    svg.appendChild(makeSvgEl("line", { x1: padL, y1: y, x2: width - padR, y2: y, class: "tl-grid" }));
    const lbl = makeSvgEl("text", { x: padL - 8, y: y + 4, "text-anchor": "end", class: "tl-axis" });
    lbl.textContent = String(val);
    svg.appendChild(lbl);
  }

  const slotW = plotW / timeline.length;
  const barW = Math.max(8, Math.min(34, slotW * 0.62));
  const stackOrder = [
    ["INFO", "tl-info"],
    ["LOW", "tl-low"],
    ["MEDIUM", "tl-med"],
    ["HIGH", "tl-high"],
    ["CRITICAL", "tl-crit"],
  ];

  timeline.forEach((d, idx) => {
    const cx = padL + idx * slotW + slotW / 2;
    const x = cx - barW / 2;
    let yCursor = padT + plotH;

    const g = makeSvgEl("g", {});
    const tip = makeSvgEl("title", {});
    tip.textContent =
      `${d.bucket} UTC — ${d.total} alert(s) ` +
      `(CRIT: ${d.CRITICAL || 0}, HIGH: ${d.HIGH || 0}, MED: ${d.MEDIUM || 0}, LOW: ${d.LOW || 0})`;
    g.appendChild(tip);

    for (const [sevKey, cls] of stackOrder) {
      const cnt = Number(d[sevKey] || 0);
      if (cnt <= 0) continue;
      const h = Math.max(2, (cnt / yMax) * plotH);
      yCursor -= h;
      g.appendChild(makeSvgEl("rect", { x: x.toFixed(1), y: yCursor.toFixed(1), width: barW.toFixed(1), height: h.toFixed(1), rx: 2, class: cls }));
    }
    svg.appendChild(g);

    const showLabel =
      timeline.length <= 8 || idx === 0 || idx === timeline.length - 1 || idx === Math.floor(timeline.length / 2);
    if (showLabel) {
      const shortTime = String(d.bucket || "").slice(5); // MM-DD HH:MM
      const t = makeSvgEl("text", { x: cx.toFixed(1), y: height - 10, "text-anchor": "middle", class: "tl-axis" });
      t.textContent = shortTime;
      svg.appendChild(t);
    }
  });

  wrap.appendChild(svg);
}

function updateLiveButtonUI(note) {
  const btn = document.getElementById("live-toggle-btn");
  const label = document.getElementById("live-toggle-label");
  if (!btn || !label) return;
  btn.setAttribute("aria-pressed", state.liveActive ? "true" : "false");
  btn.classList.toggle("is-live", state.liveActive);
  if (note) {
    label.textContent = note;
    return;
  }
  if (!state.liveActive) {
    label.textContent = "Live (10s)";
    return;
  }
  if (document.hidden) {
    label.textContent = "Live (paused)";
    return;
  }
  const remSec = Math.max(0, Math.ceil((LIVE_MAX_MS - (Date.now() - state.liveStartedAt)) / 1000));
  const mm = Math.floor(remSec / 60);
  const ss = String(remSec % 60).padStart(2, "0");
  label.textContent = `Live · ${mm}:${ss}`;
}

function stopLivePolling(note) {
  state.liveActive = false;
  if (state.liveTimerId !== null) {
    clearInterval(state.liveTimerId);
    state.liveTimerId = null;
  }
  if (state.liveTickId !== null) {
    clearInterval(state.liveTickId);
    state.liveTickId = null;
  }
  updateLiveButtonUI(note || "Live (10s)");
}

function startLivePolling() {
  stopLivePolling();
  state.liveActive = true;
  state.liveStartedAt = Date.now();
  updateLiveButtonUI();
  refreshAll();

  state.liveTimerId = setInterval(() => {
    if (!state.liveActive) return;
    if (Date.now() - state.liveStartedAt >= LIVE_MAX_MS) {
      stopLivePolling("Stopped (10m)");
      return;
    }
    if (document.hidden) {
      updateLiveButtonUI();
      return;
    }
    refreshAll();
  }, LIVE_POLL_MS);

  state.liveTickId = setInterval(() => {
    if (!state.liveActive) return;
    if (Date.now() - state.liveStartedAt >= LIVE_MAX_MS) {
      stopLivePolling("Stopped (10m)");
      return;
    }
    updateLiveButtonUI();
  }, 1000);
}

function renderDistribution(containerId, entries, total, useSeverityColors) {
  const el = document.getElementById(containerId);
  el.textContent = "";
  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.textContent = "No alerts recorded yet.";
    el.appendChild(empty);
    return;
  }
  const denom = Math.max(total, ...entries.map(([, c]) => c), 1);
  for (const [label, count] of entries) {
    const row = document.createElement("div");
    row.className = "dist-row";

    const name = document.createElement("span");
    name.className = "dist-label";
    name.textContent = label;
    name.title = label;

    const track = document.createElement("div");
    track.className = "dist-track";
    const fill = document.createElement("div");
    fill.className = `dist-fill ${useSeverityColors && SEVERITY_CLASSES.has(label) ? `sev-bar-${label}` : ""}`;
    fill.style.width = `${Math.max(2, (count / denom) * 100).toFixed(1)}%`;
    track.appendChild(fill);

    const cnt = document.createElement("span");
    cnt.className = "dist-count";
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    cnt.textContent = `${count.toLocaleString()} (${pct}%)`;

    row.append(name, track, cnt);
    el.appendChild(row);
  }
}

function makeMetaChip(labelText, valueText) {
  const chip = document.createElement("div");
  chip.className = "meta-chip";
  const lbl = document.createElement("span");
  lbl.textContent = labelText;
  const val = document.createElement("strong");
  val.textContent = valueText;
  chip.append(lbl, val);
  return chip;
}

function appendInlineFormatted(parent, text) {
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let lastIndex = 0;
  let match;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
    }
    const token = match[0];
    if (token.startsWith("**") && token.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = token.slice(2, -2);
      parent.appendChild(strong);
    } else if (token.startsWith("`") && token.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = token.slice(1, -1);
      parent.appendChild(code);
    }
    lastIndex = tokenRe.lastIndex;
  }
  if (lastIndex < text.length) {
    parent.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
}

function renderReport(reportText, alertId) {
  const container = document.getElementById("detail-report");
  const pill = document.getElementById("report-source-pill");
  container.textContent = "";

  const cleanRaw = typeof reportText === "string" ? reportText.trim() : "";
  const clean = alertId != null ? cleanRaw.replace(/\bpending-d1\b/gi, `#${alertId}`) : cleanRaw;
  if (!clean) {
    pill.className = "report-pill report-pill-empty";
    pill.textContent = "None";
    const empty = document.createElement("p");
    empty.className = "muted small report-empty";
    empty.textContent = "No AI report for this alert.";
    container.appendChild(empty);

    const toggle = document.getElementById("llm-only-toggle");
    if (toggle && !toggle.checked) {
      const jumpBtn = document.createElement("button");
      jumpBtn.type = "button";
      jumpBtn.className = "btn btn-secondary btn-sm report-jump-btn";
      jumpBtn.textContent = "Show AI reports →";
      jumpBtn.addEventListener("click", () => {
        toggle.checked = true;
        state.offset = 0;
        state.selectedId = null;
        loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
      });
      container.appendChild(jumpBtn);
    }
    return;
  }

  const isFallback = clean.toLowerCase().includes("deterministic fallback");
  pill.className = `report-pill ${isFallback ? "report-pill-empty" : "report-pill-ok"}`;
  pill.textContent = isFallback ? "Template" : "AI Summary";

  const lines = clean.split(/\r?\n/);
  const missingChecklistCount = lines.filter((l) =>
    /^[-*]\s+\[[ xX]\]\s+.*\(not available in flow record\)\s*$/i.test(l.trim())
  ).length;
  const collapseMissingChecks = missingChecklistCount > 2;
  let addedMissingNote = false;

  let currentList = null;
  let currentListTag = null;

  const ensureList = (tag) => {
    if (!currentList || currentListTag !== tag) {
      currentList = document.createElement(tag);
      currentListTag = tag;
      container.appendChild(currentList);
    }
    return currentList;
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      currentList = null;
      currentListTag = null;
      continue;
    }

    const headingMatch = line.match(/^#{1,4}\s+(.*)$/);
    if (headingMatch) {
      currentList = null;
      currentListTag = null;
      const h4 = document.createElement("h4");
      appendInlineFormatted(h4, headingMatch[1]);
      container.appendChild(h4);
      continue;
    }

    const checkMatch = line.match(/^[-*]\s+\[([ xX])\]\s+(.*)$/);
    if (checkMatch) {
      if (collapseMissingChecks && /\(not available in flow record\)\s*$/i.test(checkMatch[2])) {
        if (!addedMissingNote) {
          addedMissingNote = true;
          const note = document.createElement("p");
          note.className = "muted small report-note";
          note.textContent =
            "IPs, ports, payloads, and CVEs are not in flow records — check firewall/SIEM logs with this timestamp.";
          container.appendChild(note);
        }
        continue;
      }
      const ul = ensureList("ul");
      ul.className = "report-checklist";
      const li = document.createElement("li");
      li.className = "report-check";
      const box = document.createElement("span");
      box.className = "report-check-box";
      box.textContent = checkMatch[1].toLowerCase() === "x" ? "☑" : "☐";
      box.setAttribute("aria-hidden", "true");
      const textWrap = document.createElement("span");
      appendInlineFormatted(textWrap, checkMatch[2]);
      li.append(box, textWrap);
      ul.appendChild(li);
      continue;
    }

    const bulletMatch = line.match(/^[-*]\s+(.*)$/);
    if (bulletMatch) {
      const simplified = normalizeShapBullet(bulletMatch[1]) || bulletMatch[1];
      const ul = ensureList("ul");
      const li = document.createElement("li");
      appendInlineFormatted(li, simplified);
      ul.appendChild(li);
      continue;
    }

    const orderedMatch = line.match(/^\d+\.\s+(.*)$/);
    if (orderedMatch) {
      const ol = ensureList("ol");
      const li = document.createElement("li");
      appendInlineFormatted(li, orderedMatch[1]);
      ol.appendChild(li);
      continue;
    }

    currentList = null;
    currentListTag = null;
    const p = document.createElement("p");
    appendInlineFormatted(p, line);
    container.appendChild(p);
  }
}

function renderDetail(alert) {
  state.selectedId = alert.id;
  state.selectedAlert = alert;
  const panel = document.getElementById("detail-panel");
  const title = document.getElementById("detail-title");
  const badge = document.getElementById("detail-badge");
  const mitreEl = document.getElementById("detail-mitre");
  const repeatEl = document.getElementById("detail-repeat");
  const verdictEl = document.getElementById("detail-verdict-badge");
  const metaGrid = document.getElementById("detail-meta-grid");
  const shapList = document.getElementById("shap-list");

  title.textContent = `Alert #${alert.id} — ${alert.predicted_label}`;
  const cleanSev = String(alert.severity || "INFO").toUpperCase();
  badge.className = `badge sev-${SEVERITY_CLASSES.has(cleanSev) ? cleanSev : "INFO"}`;
  badge.textContent = cleanSev;

  const repeatCount = Number(alert.repeat_count || 1);
  if (repeatCount > 1) {
    repeatEl.textContent = `×${repeatCount} burst`;
    repeatEl.classList.remove("hidden");
  } else {
    repeatEl.textContent = "";
    repeatEl.classList.add("hidden");
  }

  const verdictInfo = VERDICT_LABELS[alert.analyst_verdict];
  if (verdictInfo) {
    verdictEl.textContent = verdictInfo.text;
    verdictEl.className = `verdict-pill ${verdictInfo.cls}`;
  } else {
    verdictEl.textContent = "";
    verdictEl.className = "verdict-pill hidden";
  }

  const mitre = mapMitre(alert.predicted_label);
  if (mitre) {
    mitreEl.textContent = `MITRE ${mitre.id} · ${mitre.tactic}`;
    mitreEl.classList.remove("hidden");
  } else {
    mitreEl.textContent = "";
    mitreEl.classList.add("hidden");
  }

  metaGrid.textContent = "";
  const evidenceText =
    alert.evidence_score !== null && alert.evidence_score !== undefined
      ? `${alert.evidence_score}/100 (flow-only)`
      : "—";
  metaGrid.append(
    makeMetaChip("Confidence", formatPct(alert.confidence)),
    makeMetaChip("Evidence Score", evidenceText),
    makeMetaChip("Source", String(alert.source || "—")),
    makeMetaChip(repeatCount > 1 ? "Last Seen (UTC)" : "Recorded (UTC)", String(alert.last_seen_at || alert.created_at || "—"))
  );

  shapList.textContent = "";
  const items = Array.isArray(alert.shap) ? alert.shap : [];
  if (items.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.textContent = "No SHAP feature attributions attached to this alert.";
    shapList.appendChild(empty);
  } else {
    const maxAbs = Math.max(...items.map((x) => Math.abs(Number(x.shap_value || 0))), 0.0001);
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "shap-row";

      const featBox = document.createElement("div");
      const name = document.createElement("div");
      name.className = "shap-feat-name";
      name.textContent = String(item.feature || "unknown");
      const valLine = document.createElement("div");
      valLine.className = "shap-feat-val";
      valLine.textContent = `Value: ${formatFeatureValue(item.feature, item.value)}`;
      featBox.append(name, valLine);

      const barWrap = document.createElement("div");
      barWrap.className = "shap-bar-wrap";
      const bar = document.createElement("div");
      const absVal = Math.abs(Number(item.shap_value || 0));
      const pct = Math.max(4, Math.min(100, (absVal / maxAbs) * 100));
      const isRiskUp = item.risk_effect === "increases_risk";
      bar.className = `shap-bar ${isRiskUp ? "shap-risk-up" : "shap-risk-down"}`;
      bar.style.width = `${pct.toFixed(1)}%`;
      barWrap.appendChild(bar);

      const score = document.createElement("div");
      score.className = "shap-score";
      const sv = Number(item.shap_value || 0);
      const sign = sv >= 0 ? "+" : "";
      score.textContent = `${sign}${sv.toFixed(2)} · ${isRiskUp ? "raises risk" : "lowers risk"}`;

      row.append(featBox, barWrap, score);
      shapList.appendChild(row);
    }
  }

  renderPlaybook(mitre);
  renderReport(alert.report_text, alert.id);
  renderTrace(alert.pipeline_trace);
  updateAnalystUI(alert);
  showAnalystFeedback("", false);

  panel.classList.remove("hidden");
  renderTableRows();
}

function renderTableRows() {
  const query = document.getElementById("search-input").value.trim().toLowerCase();
  const filtered = query
    ? state.loadedAlerts.filter((a) => {
        const hay = `${a.id} ${a.predicted_label} ${a.severity} ${a.source} ${a.created_at}`.toLowerCase();
        return hay.includes(query);
      })
    : state.loadedAlerts;

  const tbody = document.getElementById("alerts-tbody");
  tbody.textContent = "";

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "muted empty-cell";
    td.textContent = query
      ? "No alerts on this page match your search."
      : document.getElementById("llm-only-toggle").checked
        ? "No alerts with AI incident reports match the selected filters."
        : "No alerts found matching the selected severity filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const alert of filtered) {
    const tr = document.createElement("tr");
    if (alert.id === state.selectedId) {
      tr.classList.add("row-selected");
    }
    if (state.highlightedIds.has(alert.id)) {
      tr.classList.add("row-new-pulse");
    }
    tr.addEventListener("click", () => renderDetail(alert));

    const tdId = document.createElement("td");
    tdId.className = "mono";
    tdId.textContent = `#${alert.id}`;

    const tdTime = document.createElement("td");
    tdTime.className = "mono muted";
    tdTime.textContent = String(alert.last_seen_at || alert.created_at || "—");

    const tdSev = document.createElement("td");
    tdSev.appendChild(makeBadge(alert.severity));

    const tdLabel = document.createElement("td");
    tdLabel.className = "label-strong";
    tdLabel.appendChild(document.createTextNode(String(alert.predicted_label || "—")));
    const rpt = Number(alert.repeat_count || 1);
    if (rpt > 1) {
      const rp = document.createElement("span");
      rp.className = "repeat-pill inline-pill";
      rp.textContent = `×${rpt}`;
      tdLabel.appendChild(rp);
    }

    const tdConf = document.createElement("td");
    const confWrap = document.createElement("div");
    confWrap.className = "conf-cell";
    const mini = document.createElement("div");
    mini.className = "conf-mini";
    const fill = document.createElement("div");
    fill.className = "conf-mini-fill";
    const pctNum = Math.max(0, Math.min(100, Number(alert.confidence || 0) * 100));
    fill.style.width = `${pctNum.toFixed(1)}%`;
    mini.appendChild(fill);
    const pctText = document.createElement("span");
    pctText.textContent = formatPct(alert.confidence);
    confWrap.append(mini, pctText);
    tdConf.appendChild(confWrap);

    const tdSrc = document.createElement("td");
    tdSrc.className = "muted small";
    tdSrc.textContent = String(alert.source || "—");

    const tdRep = document.createElement("td");
    const hasReport = typeof alert.report_text === "string" && alert.report_text.trim().length > 0;
    if (hasReport) {
      const tag = document.createElement("span");
      tag.className = "report-tag";
      tag.textContent = "AI";
      tag.title = "AI report available";
      tdRep.appendChild(tag);
    } else {
      tdRep.className = "muted small";
      tdRep.textContent = "—";
    }

    tr.append(tdId, tdTime, tdSev, tdLabel, tdConf, tdSrc, tdRep);
    tbody.appendChild(tr);
  }
}

function updatePager() {
  const prevBtn = document.getElementById("prev-page");
  const nextBtn = document.getElementById("next-page");
  const info = document.getElementById("pager-info");

  const start = state.loadedAlerts.length > 0 ? state.offset + 1 : 0;
  const end = state.offset + state.loadedAlerts.length;
  info.textContent = `Showing ${start}–${end} (page size ${PAGE_SIZE})`;
  prevBtn.disabled = state.offset <= 0;
  nextBtn.disabled = state.lastBatchCount < PAGE_SIZE;
}

async function loadStats() {
  const resp = await fetch("/api/stats", { cache: "no-store" });
  if (!resp.ok) throw new Error(`/api/stats returned HTTP ${resp.status}`);
  const stats = await resp.json();
  const bySev = stats.by_severity || {};
  const byLbl = stats.by_label || {};
  const total = Number(stats.total_alerts || 0);
  state.totalAlerts = total;

  const topEntry = Object.entries(byLbl)[0];
  document.getElementById("kpi-total").textContent = total.toLocaleString();
  const occ = Number(stats.total_occurrences || total);
  const totalHint = document.getElementById("kpi-total-hint");
  if (occ > total) {
    totalHint.textContent = `${occ.toLocaleString()} total events`;
    totalHint.classList.remove("hidden");
  } else {
    totalHint.textContent = "";
    totalHint.classList.add("hidden");
  }
  document.getElementById("kpi-crit-high").textContent = (
    Number(bySev.CRITICAL || 0) + Number(bySev.HIGH || 0)
  ).toLocaleString();
  document.getElementById("kpi-crit-hint").textContent = `${Number(bySev.CRITICAL || 0)} critical · ${Number(bySev.HIGH || 0)} high`;
  document.getElementById("kpi-med-low").textContent = (
    Number(bySev.MEDIUM || 0) + Number(bySev.LOW || 0)
  ).toLocaleString();
  document.getElementById("kpi-top-label").textContent = topEntry ? topEntry[0] : "—";
  document.getElementById("kpi-top-hint").textContent = topEntry ? `${topEntry[1]} alert(s)` : "No attacks yet";

  const fprEl = document.getElementById("kpi-fpr");
  const fprHint = document.getElementById("kpi-fpr-hint");
  const vc = stats.verdict_counts || {};
  const tp = Number(vc.confirmed_tp || 0);
  const fp = Number(vc.false_positive || 0);
  if (stats.measured_fpr !== null && stats.measured_fpr !== undefined) {
    fprEl.textContent = `${(Number(stats.measured_fpr) * 100).toFixed(1)}%`;
    const mttt = stats.mean_triage_seconds;
    fprHint.textContent = `${fp} FP · ${tp} TP${mttt !== null && mttt !== undefined ? ` · ${mttt}s avg` : ""}`;
  } else {
    fprEl.textContent = "—";
    fprHint.textContent = "No verdicts yet";
  }

  const sevEntries = SEVERITY_ORDER
    .filter((k) => Number(bySev[k] || 0) > 0)
    .map((k) => [k, Number(bySev[k] || 0)]);
  renderDistribution("severity-chart", sevEntries, total, true);

  const lblEntries = Object.entries(byLbl)
    .slice(0, 6)
    .map(([k, v]) => [k, Number(v || 0)]);
  renderDistribution("label-chart", lblEntries, total, false);

  const tacticCounts = new Map();
  for (const [label, count] of Object.entries(byLbl)) {
    const m = mapMitre(label);
    const tactic = m ? m.tactic : "Unmapped";
    tacticCounts.set(tactic, (tacticCounts.get(tactic) || 0) + Number(count || 0));
  }
  const tacticEntries = Array.from(tacticCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
  renderDistribution("tactic-chart", tacticEntries, total, false);

  renderTimeline(stats.timeline || []);
}

async function loadAlerts() {
  const severity = document.getElementById("severity-select").value;
  const llmOnly = document.getElementById("llm-only-toggle").checked;
  syncQuickPills();
  const params = new URLSearchParams({
    limit: String(PAGE_SIZE),
    offset: String(state.offset),
  });
  if (severity && severity !== "ALL") {
    params.set("severity", severity);
  }
  if (llmOnly) {
    params.set("has_report", "1");
  }
  const resp = await fetch(`/api/alerts?${params.toString()}`, { cache: "no-store" });
  if (!resp.ok) throw new Error(`/api/alerts returned HTTP ${resp.status}`);
  const data = await resp.json();
  const alerts = Array.isArray(data.alerts) ? data.alerts : [];

  // Track brand-new or newly folded burst rows so they pulse smoothly on refresh
  const nextHighlighted = new Set();
  if (state.hasLoadedOnce) {
    for (const a of alerts) {
      const prev = state.seenVersions.get(a.id);
      const rpt = Number(a.repeat_count || 1);
      if (!prev || rpt > prev.repeat_count || (a.last_seen_at && a.last_seen_at !== prev.last_seen_at)) {
        nextHighlighted.add(a.id);
      }
    }
  }
  for (const a of alerts) {
    state.seenVersions.set(a.id, {
      repeat_count: Number(a.repeat_count || 1),
      last_seen_at: a.last_seen_at || a.created_at || "",
    });
  }
  state.hasLoadedOnce = true;
  state.highlightedIds = nextHighlighted;
  state.loadedAlerts = alerts;
  state.lastBatchCount = alerts.length;

  renderTableRows();
  updatePager();
  if (nextHighlighted.size > 0) {
    setTimeout(() => {
      state.highlightedIds.clear();
      for (const row of document.querySelectorAll("tr.row-new-pulse")) {
        row.classList.remove("row-new-pulse");
      }
    }, 3500);
  }

  // Auto-select the newest alert that has an AI incident report so visitors
  // immediately see both SHAP evidence and a live Gemini report on first load.
  if (state.selectedId === null && alerts.length > 0) {
    const withReport = alerts.find(
      (a) => typeof a.report_text === "string" && a.report_text.trim().length > 0
    );
    if (withReport) {
      renderDetail(withReport);
    } else if (!llmOnly && (!severity || severity === "ALL")) {
      try {
        const repResp = await fetch("/api/alerts?has_report=1&limit=1", { cache: "no-store" });
        const repData = repResp.ok ? await repResp.json() : null;
        const repAlert = repData && Array.isArray(repData.alerts) ? repData.alerts[0] : null;
        renderDetail(repAlert || alerts[0]);
      } catch {
        renderDetail(alerts[0]);
      }
    } else {
      renderDetail(alerts[0]);
    }
  }
}

async function refreshAll() {
  showBanner("");
  setLiveStatus(null, "Syncing…");
  try {
    await Promise.all([loadStats(), loadAlerts()]);
    setLiveStatus(true, "Live · D1");
    document.getElementById("last-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    setLiveStatus(false, "Offline");
    showBanner(`Could not load live D1 data: ${err.message}`);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const initialTheme = document.documentElement.getAttribute("data-theme") || "light";
  setTheme(initialTheme);

  document.getElementById("theme-toggle").addEventListener("click", toggleTheme);
  document.getElementById("live-toggle-btn").addEventListener("click", () => {
    if (state.liveActive) {
      stopLivePolling();
    } else {
      startLivePolling();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (state.liveActive) {
      updateLiveButtonUI();
    }
  });
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("search-input").addEventListener("input", renderTableRows);
  document.getElementById("severity-select").addEventListener("change", () => {
    state.offset = 0;
    state.selectedId = null;
    syncQuickPills();
    loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
  });
  document.getElementById("llm-only-toggle").addEventListener("change", () => {
    state.offset = 0;
    state.selectedId = null;
    syncQuickPills();
    loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
  });
  for (const pill of document.querySelectorAll(".filter-pill")) {
    pill.addEventListener("click", () => {
      const mode = pill.getAttribute("data-pill");
      const sevSel = document.getElementById("severity-select");
      const aiChk = document.getElementById("llm-only-toggle");
      if (mode === "AI") {
        sevSel.value = "ALL";
        aiChk.checked = true;
      } else {
        aiChk.checked = false;
        sevSel.value = mode || "ALL";
      }
      state.offset = 0;
      state.selectedId = null;
      syncQuickPills();
      loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
    });
  }
  document.getElementById("prev-page").addEventListener("click", () => {
    state.offset = Math.max(0, state.offset - PAGE_SIZE);
    loadAlerts().catch((err) => showBanner(`Failed to load page: ${err.message}`));
  });
  document.getElementById("next-page").addEventListener("click", () => {
    state.offset += PAGE_SIZE;
    loadAlerts().catch((err) => showBanner(`Failed to load page: ${err.message}`));
  });

  document.getElementById("download-md-btn").addEventListener("click", () => {
    if (!state.selectedAlert) return;
    triggerDownload(
      `alert-${state.selectedAlert.id}.md`,
      buildMarkdownExport(state.selectedAlert),
      "text/markdown;charset=utf-8"
    );
  });
  document.getElementById("download-html-btn").addEventListener("click", () => {
    if (!state.selectedAlert) return;
    triggerDownload(
      `alert-${state.selectedAlert.id}.html`,
      buildHtmlExport(state.selectedAlert),
      "text/html;charset=utf-8"
    );
  });

  document.getElementById("analyst-unlock-toggle").addEventListener("click", () => {
    if (getAnalystKey()) {
      setAnalystKey("");
      updateAnalystUI(state.selectedAlert);
      showAnalystFeedback("Analyst Mode locked.", false);
    } else {
      document.getElementById("analyst-auth-row").classList.toggle("hidden");
      document.getElementById("analyst-key-input").focus();
    }
  });
  document.getElementById("analyst-key-save").addEventListener("click", () => {
    const val = document.getElementById("analyst-key-input").value.trim();
    if (!val) {
      showAnalystFeedback("Enter a passcode to unlock Analyst Mode.", true);
      return;
    }
    setAnalystKey(val);
    document.getElementById("analyst-key-input").value = "";
    updateAnalystUI(state.selectedAlert);
    showAnalystFeedback("Unlocked for this browser tab session.", false);
  });
  for (const btn of document.querySelectorAll(".btn-verdict")) {
    btn.addEventListener("click", async () => {
      if (!state.selectedAlert) return;
      const key = getAnalystKey();
      if (!key) {
        showAnalystFeedback("Unlock Analyst Mode first.", true);
        return;
      }
      const verdict = btn.getAttribute("data-verdict");
      const note = document.getElementById("analyst-note-input").value.trim();
      try {
        const resp = await fetch(`/api/alerts/${state.selectedAlert.id}/verdict`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Analyst-Key": key,
          },
          body: JSON.stringify({ verdict, note }),
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.status === 401) {
          setAnalystKey("");
          updateAnalystUI(state.selectedAlert);
          showAnalystFeedback("Invalid passcode — Analyst Mode locked.", true);
          return;
        }
        if (!resp.ok) {
          showAnalystFeedback(data.error || `Failed (HTTP ${resp.status}).`, true);
          return;
        }
        const updated = data.alert;
        if (updated) {
          state.loadedAlerts = state.loadedAlerts.map((a) => (a.id === updated.id ? updated : a));
          renderDetail(updated);
        }
        showAnalystFeedback("Verdict saved.", false);
        loadStats().catch(() => {});
      } catch (err) {
        showAnalystFeedback(`Error: ${err.message}`, true);
      }
    });
  }

  refreshAll();
});
