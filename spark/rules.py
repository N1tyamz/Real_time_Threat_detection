"""Detection rules, kept free of Spark so they can be unit tested."""
from datetime import datetime
from math import asin, cos, radians, sin, sqrt

MAX_KMH = 900
MIN_KM = 500
LARGE_BYTES = 500_000_000


def distance_km(a, b):
    lat1, lon1, lat2, lon2 = map(radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 12742 * asin(sqrt(h))


def _alert(event, rule, severity, detail):
    return dict(event, rule=rule, severity=severity, detail=detail)


def detect(event, last_login):
    """Return an alert or None. `last_login` is per-user state, updated in place."""
    if event["type"] == "transfer":
        if event["bytes"] >= LARGE_BYTES:
            return _alert(event, "large_transfer", "high",
                          "%d MB to %s" % (event["bytes"] // 1_000_000, event["dest_ip"]))
        return None
    previous = last_login.get(event["user"])
    last_login[event["user"]] = event
    if not previous:
        return None
    km = distance_km(previous["location"], event["location"])
    seconds = (datetime.fromisoformat(event["timestamp"])
               - datetime.fromisoformat(previous["timestamp"])).total_seconds()
    hours = max(seconds, 1) / 3600
    if km >= MIN_KM and km / hours > MAX_KMH:
        return _alert(event, "impossible_travel", "critical",
                      "%s to %s (%d km in %d s)" % (previous["city"], event["city"], km, seconds))
    return None
