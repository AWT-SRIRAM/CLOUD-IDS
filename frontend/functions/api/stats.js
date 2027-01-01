// Cloudflare Pages Function: GET /api/stats
// Returns aggregate counts, total folded occurrences, live FPR, and MTTT.

export async function onRequestGet({ env }) {
  if (!env || !env.DB) {
    return Response.json(
      { error: "D1 database binding (DB) is not configured." },
      { status: 500 }
    );
  }

  try {
    const totalRow = await env.DB.prepare(
      "SELECT COUNT(*) AS total, COALESCE(SUM(COALESCE(repeat_count, 1)), 0) AS occurrences FROM alerts"
    ).first();
    const sevRes = await env.DB.prepare(
      "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity ORDER BY cnt DESC"
    ).all();
    const lblRes = await env.DB.prepare(
      "SELECT predicted_label, COUNT(*) AS cnt FROM alerts GROUP BY predicted_label ORDER BY cnt DESC LIMIT 20"
    ).all();
    const verdictRes = await env.DB.prepare(
      "SELECT analyst_verdict, COUNT(*) AS cnt FROM alerts WHERE analyst_verdict IS NOT NULL GROUP BY analyst_verdict"
    ).all();
    const triageRow = await env.DB.prepare(
      "SELECT AVG(MAX(0.0, (julianday(verdict_at) - julianday(created_at)) * 86400.0)) AS avg_sec FROM alerts WHERE verdict_at IS NOT NULL"
    ).first();

    const bySeverity = {};
    for (const row of sevRes.results || []) {
      bySeverity[row.severity] = Number(row.cnt || 0);
    }
    const byLabel = {};
    for (const row of lblRes.results || []) {
      byLabel[row.predicted_label] = Number(row.cnt || 0);
    }
    const verdictCounts = {};
    for (const row of verdictRes.results || []) {
      if (row.analyst_verdict) {
        verdictCounts[row.analyst_verdict] = Number(row.cnt || 0);
      }
    }
    const tp = verdictCounts.confirmed_tp || 0;
    const fp = verdictCounts.false_positive || 0;
    const measuredFpr = tp + fp > 0 ? Number((fp / (tp + fp)).toFixed(4)) : null;
    const meanTriageSeconds =
      triageRow && triageRow.avg_sec !== null && triageRow.avg_sec !== undefined
        ? Number(Number(triageRow.avg_sec).toFixed(1))
        : null;

    return Response.json(
      {
        total_alerts: Number(totalRow?.total || 0),
        total_occurrences: Number(totalRow?.occurrences || 0),
        by_severity: bySeverity,
        by_label: byLabel,
        verdict_counts: verdictCounts,
        measured_fpr: measuredFpr,
        mean_triage_seconds: meanTriageSeconds,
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
