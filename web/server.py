"""Serves the Sentinel UI and reads the Elasticsearch alerts and events indexes.

Run:  python3 web/server.py
Env:  ELASTICSEARCH_URL (default http://127.0.0.1:9200)
      HOST (default 0.0.0.0), PORT (default 3000), ES_TIMEOUT (default 4 seconds)

Endpoints (same origin, so the browser needs no CORS setup):
  GET /api/status           -> {"ok": true, "version": "8.19.x"} or 503
  GET /api/live?q=<text>    -> matching alerts/events, tab counts, index stats, or 503

Uses only the Python standard library.
"""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_network
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

WEB_DIR = Path(__file__).resolve().parent
ES_URL = os.environ.get("ELASTICSEARCH_URL", "http://127.0.0.1:9200").rstrip("/")
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "3000"))
ES_TIMEOUT = float(os.environ.get("ES_TIMEOUT", "4"))

ALERT_LIMIT = 60          # alerts shown per query (same cap as the simulation)
EVENT_LIMIT = 18          # events shown on the Events tab
ALERTED_LIMIT = 200       # recent alerts used to flag events that raised an alert
ALERT_TEXT_FIELDS = ("user", "type", "city", "rule", "severity", "detail")
EVENT_TEXT_FIELDS = ("user", "type", "city")
SORT = [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]


class ElasticUnavailable(Exception):
    """Elasticsearch cannot be reached or returned an error."""


def es_request(path, body=None, timeout=ES_TIMEOUT):
    data = None if body is None else json.dumps(body).encode()
    request = Request(
        ES_URL + path,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="GET" if body is None else "POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError as error:
        raw = error.read()
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}
        if error.code == 404 and b"index_not_found_exception" in raw:
            return None  # Elasticsearch is up, but the index does not exist yet
        reason = payload.get("error") or error.reason
        if isinstance(reason, dict):
            reason = reason.get("reason", str(reason))
        raise ElasticUnavailable("%s: %s" % (error.code, reason))
    except (URLError, OSError, ValueError) as error:
        raise ElasticUnavailable(str(getattr(error, "reason", error)))


def es_search(index, body):
    result = es_request("/%s/_search" % index, body)
    if result is None:
        result = {"hits": {"total": {"value": 0}, "hits": []}}
    return result


def hits_total(result):
    total = result.get("hits", {}).get("total", 0)
    return total.get("value", 0) if isinstance(total, dict) else int(total or 0)


def source_hits(result):
    docs = []
    for hit in result.get("hits", {}).get("hits", []):
        doc = dict(hit.get("_source") or {})
        doc.setdefault("event_id", hit.get("_id"))
        docs.append(doc)
    return docs


def wildcard_escape(token):
    return re.sub(r"([*?\\])", r"\\\1", token)


def ip_clauses(token):
    """Exact IP or CIDR tokens are matched against the ip and dest_ip fields."""
    try:
        ip_network(token, strict=False)
    except ValueError:
        return []
    return [{"term": {"ip": token}}, {"term": {"dest_ip": token}}]


def build_query(text, text_fields):
    """Every word must match at least one field (case-insensitive substring)."""
    tokens = [t for t in (text or "").lower().split() if t][:12]
    if not tokens:
        return {"match_all": {}}
    must = []
    for token in tokens:
        should = [
            {"wildcard": {field: {"value": "*" + wildcard_escape(token) + "*", "case_insensitive": True}}}
            for field in text_fields
        ]
        should += ip_clauses(token)
        must.append({"bool": {"should": should, "minimum_should_match": 1}})
    return {"bool": {"must": must}}


def live_payload(query):
    alerts = es_search("alerts", {
        "size": ALERT_LIMIT,
        "track_total_hits": True,
        "sort": SORT,
        "query": build_query(query, ALERT_TEXT_FIELDS),
        "aggs": {"users": {"cardinality": {"field": "user"}}},
    })
    events = es_search("events", {
        "size": EVENT_LIMIT,
        "track_total_hits": True,
        "sort": SORT,
        "query": build_query(query, EVENT_TEXT_FIELDS),
    })
    overview = es_search("alerts", {
        "size": 0,
        "track_total_hits": True,
        "query": {"match_all": {}},
        "aggs": {
            "by_rule": {"terms": {"field": "rule", "size": 10}},
            "by_severity": {"terms": {"field": "severity", "size": 10}},
            "top_users": {"terms": {"field": "user", "size": 4}},
        },
    })
    recent = es_search("alerts", {
        "size": ALERTED_LIMIT,
        "_source": ["event_id", "rule"],
        "sort": SORT,
        "query": {"match_all": {}},
    })
    events_total = es_search("events", {"size": 0, "track_total_hits": True})

    aggs = overview.get("aggregations", {})
    by_rule = {b["key"]: b["doc_count"] for b in aggs.get("by_rule", {}).get("buckets", [])}
    by_severity = {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])}
    top_users = [{"user": b["key"], "count": b["doc_count"]} for b in aggs.get("top_users", {}).get("buckets", [])]
    alerted = {}
    for doc in source_hits(recent):
        if doc.get("event_id") and doc.get("rule"):
            alerted[doc["event_id"]] = doc["rule"]
    alert_aggs = alerts.get("aggregations", {})

    return {
        "ok": True,
        "source": "elasticsearch",
        "query": query,
        "alerts": source_hits(alerts),
        "events": source_hits(events),
        "counts": {
            "alerts": hits_total(alerts),
            "users": alert_aggs.get("users", {}).get("value", 0),
            "events": hits_total(events),
        },
        "stats": {
            "alerts": hits_total(overview),
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "events": hits_total(events_total),
            "byRule": by_rule,
            "topUsers": top_users,
        },
        "alerted": alerted,
    }


def status_payload():
    info = es_request("/", timeout=min(ES_TIMEOUT, 2.5)) or {}
    return {
        "ok": True,
        "source": "elasticsearch",
        "version": (info.get("version") or {}).get("number"),
    }


CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Sentinel/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    def send_json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/status":
            try:
                self.send_json(200, status_payload())
            except ElasticUnavailable as error:
                self.send_json(503, {"ok": False, "source": "elasticsearch", "error": str(error)})
            return
        if parsed.path == "/api/live":
            query = (parse_qs(parsed.query).get("q") or [""])[0].strip()[:200]
            try:
                self.send_json(200, live_payload(query))
            except ElasticUnavailable as error:
                self.send_json(503, {"ok": False, "source": "elasticsearch", "error": str(error)})
            return
        if parsed.path.startswith("/api/"):
            self.send_json(404, {"ok": False, "error": "Unknown API endpoint"})
            return
        self.serve_static(parsed.path)

    def serve_static(self, path):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (WEB_DIR / rel).resolve()
        if target.parent != WEB_DIR and WEB_DIR not in target.parents:
            self.send_error(404)
            return
        if not target.is_file():
            self.send_error(404)
            return
        data = target.read_bytes()
        ctype = CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("Sentinel UI: http://localhost:%d" % PORT)
    print("Elasticsearch: %s (the UI falls back to the simulation when unreachable)" % ES_URL)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")


if __name__ == "__main__":
    main()
