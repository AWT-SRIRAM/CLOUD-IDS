// Cloudflare Pages Function: GET /api/alerts
// Bound natively to Cloudflare D1 via env.DB (zero credentials in browser).
// Sorts by COALESCE(last_seen_at, created_at) DESC so folded bursts bubble up.

const ALLOWED_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) ? n : fallback;
}

function safeParseArray(raw) {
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
  const hasReportParam = (url.searchParams.get("has_report") || "").trim().toLowerCase();
  const hasReportOnly = hasReportParam === "1" || hasReportParam === "true";

  const conditions = [];
  const binds = [];
  if (hasSeverity) {
    conditions.push("severity = ?");
    binds.push(severityParam);
  }
  if (hasReportOnly) {
    conditions.push("report_text IS NOT NULL AND TRIM(report_text) != ''");
  }
  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

  try {
    const stmt = env.DB.prepare(
      `SELECT id, created_at, source, predicted_label, confidence, severity,
              shap_json, report_text, repeat_count, last_seen_at, evidence_score,
              pipeline_trace_json, analyst_verdict, analyst_note, verdict_at
       FROM alerts
       ${whereClause}
       ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC
       LIMIT ? OFFSET ?`
    ).bind(...binds, limit, offset);

    const { results = [] } = await stmt.all();
    const alerts = results.map((row) => ({
      ...row,
      repeat_count: Number(row.repeat_count || 1),
      shap: safeParseArray(row.shap_json),
      pipeline_trace: safeParseArray(row.pipeline_trace_json),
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
