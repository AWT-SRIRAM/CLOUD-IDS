// CLOUD-IDS Cloudflare Pages Dashboard Client
// Uses textContent / createElement exclusively so alert data is never rendered as raw HTML (XSS-safe).

const SEVERITY_CLASSES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);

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

function renderDetail(alert) {
  const panel = document.getElementById("detail-panel");
  const title = document.getElementById("detail-title");
  const badge = document.getElementById("detail-badge");
  const meta = document.getElementById("detail-meta");
  const shapList = document.getElementById("shap-list");

  title.textContent = `Alert #${alert.id} — ${alert.predicted_label}`;
  const cleanSev = String(alert.severity || "INFO").toUpperCase();
  badge.className = `badge sev-${SEVERITY_CLASSES.has(cleanSev) ? cleanSev : "INFO"}`;
  badge.textContent = cleanSev;
  meta.textContent = `Confidence: ${formatPct(alert.confidence)} | Source: ${alert.source} | Time: ${alert.created_at}`;

  shapList.textContent = "";
  const items = Array.isArray(alert.shap) ? alert.shap : [];
  if (items.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No SHAP feature attributions attached to this alert.";
    shapList.appendChild(empty);
  } else {
    const maxAbs = Math.max(...items.map((x) => Math.abs(Number(x.shap_value || 0))), 0.0001);
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "shap-row";

      const name = document.createElement("span");
      name.textContent = `${item.feature} (${item.value})`;

      const barWrap = document.createElement("div");
      barWrap.className = "shap-bar-wrap";
      const bar = document.createElement("div");
      const absVal = Math.abs(Number(item.shap_value || 0));
      const pct = Math.max(4, Math.min(100, (absVal / maxAbs) * 100));
      const isRiskUp = item.risk_effect === "increases_risk";
      bar.className = `shap-bar ${isRiskUp ? "shap-risk-up" : "shap-risk-down"}`;
      bar.style.width = `${pct.toFixed(1)}%`;
      barWrap.appendChild(bar);

      const val = document.createElement("span");
      val.className = "muted";
      val.textContent = `${Number(item.shap_value || 0).toFixed(4)} (${isRiskUp ? "increases risk" : "decreases risk"})`;

      row.append(name, barWrap, val);
      shapList.appendChild(row);
    }
  }

  panel.classList.remove("hidden");
}

async function loadStats() {
  const resp = await fetch("/api/stats", { cache: "no-store" });
  if (!resp.ok) throw new Error(`/api/stats returned HTTP ${resp.status}`);
  const stats = await resp.json();
  const bySev = stats.by_severity || {};
  const byLbl = stats.by_label || {};
  const topLabel = Object.keys(byLbl)[0] || "—";

  document.getElementById("kpi-total").textContent = String(stats.total_alerts ?? 0);
  document.getElementById("kpi-crit-high").textContent = String(
    Number(bySev.CRITICAL || 0) + Number(bySev.HIGH || 0)
  );
  document.getElementById("kpi-med-low").textContent = String(
    Number(bySev.MEDIUM || 0) + Number(bySev.LOW || 0)
  );
  document.getElementById("kpi-top-label").textContent = topLabel;
}

async function loadAlerts() {
  const severity = document.getElementById("severity-select").value;
  const params = new URLSearchParams({ limit: "100", offset: "0" });
  if (severity && severity !== "ALL") {
    params.set("severity", severity);
  }
  const resp = await fetch(`/api/alerts?${params.toString()}`, { cache: "no-store" });
  if (!resp.ok) throw new Error(`/api/alerts returned HTTP ${resp.status}`);
  const data = await resp.json();
  const alerts = Array.isArray(data.alerts) ? data.alerts : [];

  const tbody = document.getElementById("alerts-tbody");
  tbody.textContent = "";

  if (alerts.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "muted";
    td.textContent = "No alerts found matching the current filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const alert of alerts) {
    const tr = document.createElement("tr");
    tr.addEventListener("click", () => renderDetail(alert));

    const tdId = document.createElement("td");
    tdId.textContent = String(alert.id);
    const tdTime = document.createElement("td");
    tdTime.textContent = String(alert.created_at || "");
    const tdSev = document.createElement("td");
    tdSev.appendChild(makeBadge(alert.severity));
    const tdLabel = document.createElement("td");
    tdLabel.textContent = String(alert.predicted_label || "");
    const tdConf = document.createElement("td");
    tdConf.textContent = formatPct(alert.confidence);
    const tdSrc = document.createElement("td");
    tdSrc.textContent = String(alert.source || "");

    tr.append(tdId, tdTime, tdSev, tdLabel, tdConf, tdSrc);
    tbody.appendChild(tr);
  }
}

async function refreshAll() {
  showBanner("");
  try {
    await Promise.all([loadStats(), loadAlerts()]);
  } catch (err) {
    showBanner(`Could not load live D1 data: ${err.message}`);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("severity-select").addEventListener("change", loadAlerts);
  refreshAll();
});
