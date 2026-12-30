// Cloudflare Pages Function: GET /api/stats
// Bound natively to Cloudflare D1 via env.DB (zero credentials in browser).

export async function onRequestGet({ env }) {
  if (!env || !env.DB) {
    return Response.json(
      { error: "D1 database binding (DB) is not configured." },
      { status: 500 }
    );
  }

  try {
    const totalRow = await env.DB.prepare("SELECT COUNT(*) AS total FROM alerts").first();
    const sevRes = await env.DB.prepare(
      "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity ORDER BY cnt DESC"
    ).all();
    const lblRes = await env.DB.prepare(
      "SELECT predicted_label, COUNT(*) AS cnt FROM alerts GROUP BY predicted_label ORDER BY cnt DESC LIMIT 20"
    ).all();

    const bySeverity = {};
    for (const row of sevRes.results || []) {
      bySeverity[row.severity] = Number(row.cnt || 0);
    }
    const byLabel = {};
    for (const row of lblRes.results || []) {
      byLabel[row.predicted_label] = Number(row.cnt || 0);
    }

    return Response.json(
      {
        total_alerts: Number(totalRow?.total || 0),
        by_severity: bySeverity,
        by_label: byLabel,
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  } catch (err) {
    return Response.json(
      { error: "Failed to query alert stats from D1.", detail: String(err?.message || err) },
      { status: 500 }
    );
  }
}
