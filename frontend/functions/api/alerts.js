// Cloudflare Pages Function: GET /api/alerts
// Bound natively to Cloudflare D1 via env.DB (zero credentials in browser).
// Clamps limit (1..200) and offset (>= 0) to protect D1 daily row-read quota.

const ALLOWED_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) ? n : fallback;
}

function safeParseShap(raw) {
  try {
    const parsed = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export async function onRequestGet({ request, env }) {
  if (!env || !env.DB) {
    return Response.json(
      { error: "D1 database binding (DB) is not configured." },
      { status: 500 }
    );
  }

  const url = new URL(request.url);
  const rawLimit = parsePositiveInt(url.searchParams.get("limit"), 50);
  const rawOffset = parsePositiveInt(url.searchParams.get("offset"), 0);
  const limit = Math.max(1, Math.min(rawLimit, 200));
  const offset = Math.max(0, rawOffset);

  const severityParam = (url.searchParams.get("severity") || "").trim().toUpperCase();
  const hasSeverity = severityParam && severityParam !== "ALL" && ALLOWED_SEVERITIES.has(severityParam);

  try {
    let stmt;
    if (hasSeverity) {
      stmt = env.DB.prepare(
        `SELECT id, created_at, source, predicted_label, confidence, severity, shap_json, report_text
         FROM alerts
         WHERE severity = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ? OFFSET ?`
      ).bind(severityParam, limit, offset);
    } else {
      stmt = env.DB.prepare(
        `SELECT id, created_at, source, predicted_label, confidence, severity, shap_json, report_text
         FROM alerts
         ORDER BY created_at DESC, id DESC
         LIMIT ? OFFSET ?`
      ).bind(limit, offset);
    }

    const { results = [] } = await stmt.all();
    const alerts = results.map((row) => ({
      ...row,
      shap: safeParseShap(row.shap_json),
    }));

    return Response.json(
      { count: alerts.length, limit, offset, alerts },
      { headers: { "Cache-Control": "no-store" } }
    );
  } catch (err) {
    return Response.json(
      { error: "Failed to query alerts from D1.", detail: String(err?.message || err) },
      { status: 500 }
    );
  }
}
