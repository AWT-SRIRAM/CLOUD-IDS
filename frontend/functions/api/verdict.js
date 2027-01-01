// Cloudflare Worker Handler: POST /api/alerts/:id/verdict
// Protected by the ANALYST_API_KEY Worker secret (passed via X-Analyst-Key header).
// Returns HTTP 401 when locked/invalid, HTTP 503 if the secret is not configured.

const ALLOWED_VERDICTS = new Set(["confirmed_tp", "false_positive", "needs_review"]);
const MAX_NOTE_LENGTH = 500;

function safeParseArray(raw) {
  try {
    const parsed = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a || ""))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b || ""))),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

export async function onRequestPost({ request, env, alertId }) {
  if (!env || !env.DB) {
    return Response.json({ error: "D1 database binding (DB) is not configured." }, { status: 500 });
  }

  const expectedKey = typeof env.ANALYST_API_KEY === "string" ? env.ANALYST_API_KEY.trim() : "";
  if (!expectedKey) {
    return Response.json(
      { error: "Analyst mode is locked (ANALYST_API_KEY secret is not configured)." },
      { status: 503 }
    );
  }

  const suppliedKey = (request.headers.get("X-Analyst-Key") || "").trim();
  if (!suppliedKey || !(await constantTimeEqual(suppliedKey, expectedKey))) {
    return Response.json(
      { error: "Unauthorized — invalid or missing analyst passcode." },
      { status: 401 }
    );
  }

  const numericId = Number.parseInt(String(alertId || ""), 10);
  if (!Number.isFinite(numericId) || numericId <= 0) {
    return Response.json({ error: "Invalid alert ID." }, { status: 400 });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Request body must be valid JSON." }, { status: 400 });
  }

  const verdict = String(body?.verdict || "").trim().toLowerCase();
  if (!ALLOWED_VERDICTS.has(verdict)) {
    return Response.json(
      { error: "verdict must be one of: confirmed_tp, false_positive, needs_review." },
      { status: 400 }
    );
  }

  const rawNote = String(body?.note || "")
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ")
    .trim()
    .slice(0, MAX_NOTE_LENGTH);
  const note = rawNote.length > 0 ? rawNote : null;

  try {
    const updateRes = await env.DB.prepare(
      `UPDATE alerts
       SET analyst_verdict = ?, analyst_note = ?, verdict_at = datetime('now')
       WHERE id = ?`
    )
      .bind(verdict, note, numericId)
      .run();

    if (!updateRes?.meta || Number(updateRes.meta.changes || 0) === 0) {
      return Response.json({ error: `Alert #${numericId} not found.` }, { status: 404 });
    }

    const row = await env.DB.prepare(
      `SELECT id, created_at, source, predicted_label, confidence, severity,
              shap_json, report_text, repeat_count, last_seen_at, evidence_score,
              pipeline_trace_json, analyst_verdict, analyst_note, verdict_at
       FROM alerts WHERE id = ?`
    )
      .bind(numericId)
      .first();

    return Response.json(
      {
        ok: true,
        alert: row
          ? {
              ...row,
              repeat_count: Number(row.repeat_count || 1),
              shap: safeParseArray(row.shap_json),
              pipeline_trace: safeParseArray(row.pipeline_trace_json),
            }
          : null,
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  } catch (err) {
    return Response.json(
      { error: "Failed to save analyst verdict.", detail: String(err?.message || err) },
      { status: 500 }
    );
  }
}
