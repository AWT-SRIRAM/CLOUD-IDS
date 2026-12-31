// Cloudflare Workers Static Assets entrypoint for CLOUD-IDS.
// Routes /api/alerts and /api/stats to the shared handlers in ./functions/api/,
// and delegates all static frontend files to env.ASSETS.

import { onRequestGet as handleAlertsGet } from "./functions/api/alerts.js";
import { onRequestGet as handleStatsGet } from "./functions/api/stats.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/api/alerts") {
      return handleAlertsGet({ request, env });
    }
    if (request.method === "GET" && url.pathname === "/api/stats") {
      return handleStatsGet({ request, env });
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
