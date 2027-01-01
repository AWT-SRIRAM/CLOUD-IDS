// CLOUD-IDS Live Alert Dashboard (Cloudflare Workers + D1)
// Strictly XSS-safe DOM rendering (createElement / textContent only — zero innerHTML).

const SEVERITY_CLASSES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const PAGE_SIZE = 25;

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

const state = {
  offset: 0,
  lastBatchCount: 0,
  selectedId: null,
  loadedAlerts: [],
  totalAlerts: 0,
};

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
    pill.textContent = "Not generated";
    const empty = document.createElement("p");
    empty.className = "muted small report-empty";
    empty.textContent =
      "No AI incident report is attached to this alert (scored before Gemini reporting was enabled, or outside the batch severity cap). " +
      "New attacks scored in the Hugging Face Space with GEMINI_API_KEY configured will appear here automatically.";
    container.appendChild(empty);

    const toggle = document.getElementById("llm-only-toggle");
    if (toggle && !toggle.checked) {
      const jumpBtn = document.createElement("button");
      jumpBtn.type = "button";
      jumpBtn.className = "btn btn-secondary btn-sm report-jump-btn";
      jumpBtn.textContent = "Show alerts with AI reports →";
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
  pill.textContent = isFallback ? "Template Fallback" : "AI Summary · Grounded";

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
            "Flow-only record: source/destination IPs, ports, hostnames, payloads, and CVEs are not available — cross-check firewall/SIEM logs using the timestamp and MITRE technique above.";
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
  const panel = document.getElementById("detail-panel");
  const title = document.getElementById("detail-title");
  const badge = document.getElementById("detail-badge");
  const mitreEl = document.getElementById("detail-mitre");
  const metaGrid = document.getElementById("detail-meta-grid");
  const shapList = document.getElementById("shap-list");

  title.textContent = `Alert #${alert.id} — ${alert.predicted_label}`;
  const cleanSev = String(alert.severity || "INFO").toUpperCase();
  badge.className = `badge sev-${SEVERITY_CLASSES.has(cleanSev) ? cleanSev : "INFO"}`;
  badge.textContent = cleanSev;

  const mitre = mapMitre(alert.predicted_label);
  if (mitre) {
    mitreEl.textContent = `MITRE ${mitre.id} · ${mitre.tactic}`;
    mitreEl.classList.remove("hidden");
  } else {
    mitreEl.textContent = "";
    mitreEl.classList.add("hidden");
  }

  metaGrid.textContent = "";
  metaGrid.append(
    makeMetaChip("Confidence", formatPct(alert.confidence)),
    makeMetaChip("Source", String(alert.source || "—")),
    makeMetaChip("Recorded (UTC)", String(alert.created_at || "—")),
    makeMetaChip("Model Output", String(alert.predicted_label || "—"))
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

  renderReport(alert.report_text, alert.id);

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
    tr.addEventListener("click", () => renderDetail(alert));

    const tdId = document.createElement("td");
    tdId.className = "mono";
    tdId.textContent = `#${alert.id}`;

    const tdTime = document.createElement("td");
    tdTime.className = "mono muted";
    tdTime.textContent = String(alert.created_at || "—");

    const tdSev = document.createElement("td");
    tdSev.appendChild(makeBadge(alert.severity));

    const tdLabel = document.createElement("td");
    tdLabel.className = "label-strong";
    tdLabel.textContent = String(alert.predicted_label || "—");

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
      tag.textContent = "LLM";
      tag.title = "AI incident report available";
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
  document.getElementById("kpi-crit-high").textContent = (
    Number(bySev.CRITICAL || 0) + Number(bySev.HIGH || 0)
  ).toLocaleString();
  document.getElementById("kpi-crit-hint").textContent = `${Number(bySev.CRITICAL || 0)} critical · ${Number(bySev.HIGH || 0)} high`;
  document.getElementById("kpi-med-low").textContent = (
    Number(bySev.MEDIUM || 0) + Number(bySev.LOW || 0)
  ).toLocaleString();
  document.getElementById("kpi-top-label").textContent = topEntry ? topEntry[0] : "—";
  document.getElementById("kpi-top-hint").textContent = topEntry ? `${topEntry[1]} alert(s)` : "No attacks yet";

  const sevEntries = SEVERITY_ORDER
    .filter((k) => Number(bySev[k] || 0) > 0)
    .map((k) => [k, Number(bySev[k] || 0)]);
  renderDistribution("severity-chart", sevEntries, total, true);

  const lblEntries = Object.entries(byLbl)
    .slice(0, 6)
    .map(([k, v]) => [k, Number(v || 0)]);
  renderDistribution("label-chart", lblEntries, total, false);
}

async function loadAlerts() {
  const severity = document.getElementById("severity-select").value;
  const llmOnly = document.getElementById("llm-only-toggle").checked;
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
  state.loadedAlerts = alerts;
  state.lastBatchCount = alerts.length;

  renderTableRows();
  updatePager();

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
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("search-input").addEventListener("input", renderTableRows);
  document.getElementById("severity-select").addEventListener("change", () => {
    state.offset = 0;
    state.selectedId = null;
    loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
  });
  document.getElementById("llm-only-toggle").addEventListener("change", () => {
    state.offset = 0;
    state.selectedId = null;
    loadAlerts().catch((err) => showBanner(`Failed to filter alerts: ${err.message}`));
  });
  document.getElementById("prev-page").addEventListener("click", () => {
    state.offset = Math.max(0, state.offset - PAGE_SIZE);
    loadAlerts().catch((err) => showBanner(`Failed to load page: ${err.message}`));
  });
  document.getElementById("next-page").addEventListener("click", () => {
    state.offset += PAGE_SIZE;
    loadAlerts().catch((err) => showBanner(`Failed to load page: ${err.message}`));
  });

  refreshAll();
});
