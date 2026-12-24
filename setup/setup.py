"""Creates index mappings, then the Kibana data views and dashboard."""
import json, time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ES, KB = "http://elasticsearch:9200", "http://kibana:5601"


def call(url, method="GET", data=None, headers=None):
    with urlopen(Request(url, data, headers or {}, method=method), timeout=60) as r:
        return json.load(r)


def wait(url):
    for _ in range(120):
        try:
            return call(url)
        except (OSError, ValueError):
            time.sleep(3)
    raise SystemExit("Timed out waiting for " + url)


def obj(kind, id_, attributes, refs=()):
    return {"type": kind, "id": id_, "attributes": attributes, "references": list(refs)}


def source(view):
    return ({"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": [],
             "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
            [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": view}])


def vis(id_, title, kind, view, extra_aggs=(), params=None):
    aggs = [{"id": "1", "type": "count", "schema": "metric", "params": {}}, *extra_aggs]
    meta, refs = source(view)
    state = {"title": title, "type": kind, "aggs": aggs, "params": params or {}}
    return obj("visualization", id_, {"title": title, "visState": json.dumps(state),
               "uiStateJSON": "{}", "kibanaSavedObjectMeta": meta}, refs)


def terms(field, schema):
    return {"id": "2", "type": "terms", "schema": schema,
            "params": {"field": field, "size": 10, "orderBy": "1", "order": "desc"}}


TIMELINE = {"id": "2", "type": "date_histogram", "schema": "segment",
            "params": {"field": "timestamp", "interval": "auto"}}


def saved_objects():
    meta, refs = source("alerts")
    items = [obj("index-pattern", n, {"title": n, "timeFieldName": "timestamp"}) for n in ("alerts", "events")]
    items += [
        vis("total", "Total alerts", "metric", "alerts"),
        vis("by-rule", "Alerts by rule", "pie", "alerts", [terms("rule", "segment")]),
        vis("by-user", "Top alerted users", "table", "alerts", [terms("user", "bucket")]),
        vis("traffic", "Events over time", "histogram", "events", [TIMELINE]),
        obj("search", "latest", {"title": "Latest alerts", "columns": ["user", "rule", "severity", "detail"],
            "sort": [["timestamp", "desc"]], "kibanaSavedObjectMeta": meta}, refs),
    ]
    layout = [("visualization", "total", 0, 0, 12), ("visualization", "by-rule", 12, 0, 18),
              ("visualization", "by-user", 30, 0, 18), ("visualization", "traffic", 0, 12, 48),
              ("search", "latest", 0, 24, 48)]
    panels = [{"panelIndex": i, "panelRefName": "panel_" + i, "embeddableConfig": {},
               "gridData": {"x": x, "y": y, "w": w, "h": 12, "i": i}} for _, i, x, y, w in layout]
    items.append(obj("dashboard", "soc", {"title": "Threat Detection SOC", "panelsJSON": json.dumps(panels),
        "timeRestore": True, "timeFrom": "now-15m", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 5000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"}},
        [{"name": "panel_" + i, "type": t, "id": i} for t, i, *_ in layout]))
    return items


def main():
    wait(ES)
    fields = {k: {"type": "keyword"} for k in
              ("event_id", "type", "user", "city", "rule", "severity", "detail")}
    fields.update(timestamp={"type": "date"}, location={"type": "geo_point"}, bytes={"type": "long"},
                  ip={"type": "ip"}, dest_ip={"type": "ip"})
    body = json.dumps({"settings": {"number_of_replicas": 0}, "mappings": {"properties": fields}}).encode()
    for index in ("events", "alerts"):
        try:
            call(f"{ES}/{index}", "PUT", body, {"Content-Type": "application/json"})
        except HTTPError as error:
            if b"resource_already_exists" not in error.read():
                raise
    wait(KB + "/api/status")
    ndjson = "\n".join(json.dumps(o) for o in saved_objects())
    form = ('--x\r\nContent-Disposition: form-data; name="file"; filename="d.ndjson"\r\n'
            'Content-Type: application/ndjson\r\n\r\n' + ndjson + "\r\n--x--\r\n").encode()
    result = call(KB + "/api/saved_objects/_import?overwrite=true", "POST", form,
                  {"kbn-xsrf": "true", "Content-Type": "multipart/form-data; boundary=x"})
    print("Dashboard import:", "ok" if result["success"] else result["errors"])


if __name__ == "__main__":
    main()
