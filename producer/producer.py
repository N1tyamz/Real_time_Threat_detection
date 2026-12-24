"""Generates fake login and network-transfer events (documentation IP ranges only)."""
import json, random, time, uuid
from datetime import datetime, timezone

CITIES = {"Astana": (51.17, 71.45), "Delhi": (28.61, 77.21), "London": (51.51, -0.13),
          "New York": (40.71, -74.01), "Tokyo": (35.68, 139.69)}
USERS = {f"user{i:02d}": city for i, city in enumerate(list(CITIES) * 4)}


def make_event(user=None, kind=None, attack=False):
    user = user or random.choice(list(USERS))
    kind = kind or random.choice(["login", "transfer"])
    city = USERS[user]
    event = {"event_id": str(uuid.uuid4()), "type": kind, "user": user,
             "timestamp": datetime.now(timezone.utc).isoformat(),
             "ip": f"203.0.113.{random.randint(1, 254)}"}
    if kind == "login":
        if attack:
            city = random.choice([c for c in CITIES if c != city])
        lat, lon = CITIES[city]
        event.update(city=city, location={"lat": lat, "lon": lon})
    else:
        size = random.randint(600, 5000) if attack else random.randint(1, 50)
        event.update(bytes=size * 1_000_000, dest_ip=f"198.51.100.{random.randint(1, 254)}")
    return event


def main():
    from kafka import KafkaProducer
    producer = KafkaProducer(bootstrap_servers="kafka:9092",
                             value_serializer=lambda v: json.dumps(v).encode())
    print("Producing events...")
    while True:
        event = make_event(attack=random.random() < 0.03)
        producer.send("events", key=event["user"].encode(), value=event)
        time.sleep(0.5)


if __name__ == "__main__":
    main()
