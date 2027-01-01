// Cloudflare Pages Function: GET /api/stats
// Returns aggregate counts, total folded occurrences, live FPR, MTTT,
// and minute-bucketed severity timeline for the Alerts-over-Time SVG chart.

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
    const timelineRes = await env.DB.prepare(
      `SELECT substr(COALESCE(last_seen_at, created_at), 1, 16) AS bucket,
              severity,
              COUNT(*) AS cnt
       FROM alerts
       GROUP BY bucket, severity
       ORDER BY bucket DESC
       LIMIT 120`
    ).all();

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

    // Group minute buckets into chronological array (up to latest 24 buckets)
    const bucketMap = new Map();
    for (const row of timelineRes.results || []) {
      const b = String(row.bucket || "");
      if (!b) continue;
      if (!bucketMap.has(b)) {
        bucketMap.set(b, { bucket: b, total: 0, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 });
      }
      const entry = bucketMap.get(b);
      const sev = String(row.severity || "INFO").toUpperCase();
      const cnt = Number(row.cnt || 0);
      if (sev in entry) {
        entry[sev] += cnt;
      }
      entry.total += cnt;
    }
    const timeline = Array.from(bucketMap.values())
      .sort((a, b) => a.bucket.localeCompare(b.bucket))
      .slice(-24);

    return Response.json(
      {
        total_alerts: Number(totalRow?.total || 0),
        total_occurrences: Number(totalRow?.occurrences || 0),
        by_severity: bySeverity,
        by_label: byLabel,
        verdict_counts: verdictCounts,
        measured_fpr: measuredFpr,
        mean_triage_seconds: meanTriageSeconds,
        timeline,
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
