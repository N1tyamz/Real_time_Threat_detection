// Serves the static Sentinel UI for the hosted demo.
// There is no Python server or Elasticsearch on Cloudflare, so /api/status
// returns 503 and the page uses its built-in in-browser simulation.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return new Response(JSON.stringify({ ok: false, source: 'none', error: 'Elasticsearch is not available on the hosted demo' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
      });
    }
    return env.ASSETS.fetch(request);
  }
};
