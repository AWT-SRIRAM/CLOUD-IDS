// Cloudflare Workers Static Assets entrypoint for CLOUD-IDS.
// Routes /api/alerts, /api/stats, and POST /api/alerts/:id/verdict to ./functions/api/,
// and delegates all static frontend files to env.ASSETS.

import { onRequestGet as handleAlertsGet } from "./functions/api/alerts.js";
import { onRequestGet as handleStatsGet } from "./functions/api/stats.js";
import { onRequestPost as handleVerdictPost } from "./functions/api/verdict.js";

const VERDICT_ROUTE_RE = /^\/api\/alerts\/(\d+)\/verdict$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/api/alerts") {
      return handleAlertsGet({ request, env });
    }
    if (request.method === "GET" && url.pathname === "/api/stats") {
      return handleStatsGet({ request, env });
    }
    const verdictMatch = url.pathname.match(VERDICT_ROUTE_RE);
    if (request.method === "POST" && verdictMatch) {
      return handleVerdictPost({ request, env, alertId: verdictMatch[1] });
    }
    if (url.pathname.startsWith("/api/")) {
      return Response.json({ error: "API route not found." }, { status: 404 });
    }

    if (env && env.ASSETS && typeof env.ASSETS.fetch === "function") {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not Found", { status: 404 });
  },
};
