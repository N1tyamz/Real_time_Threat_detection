<p align="center"><img src="docs/banner.png" alt="Real-Time Threat Detection Engine banner" width="100%"></p>

<p align="center">
<img src="https://img.shields.io/badge/Kafka-4.3-231f20?style=for-the-badge">
<img src="https://img.shields.io/badge/Spark-3.5-e25a1c?style=for-the-badge">
<img src="https://img.shields.io/badge/Elasticsearch-8.19-005571?style=for-the-badge">
<img src="https://img.shields.io/badge/Kibana-dashboard-e8488b?style=for-the-badge">
</p>

# Real-Time Threat Detection Engine
Streams simulated login and network events through Kafka and Spark, raises alerts, and shows them live in Kibana.

> **Status:** rule unit tests pass; the full Docker pipeline and dashboard are not yet verified.

## Dashboard preview
<p align="center"><img src="docs/dashboard-preview.svg" alt="Concept mockup of the dashboard with sample data" width="100%"></p>

*Concept mockup with made-up sample data, not a screenshot. The real Kibana dashboard will look different.*

## Architecture
```mermaid
flowchart LR
  P[Python generator] --> K[Kafka] --> S[Spark Structured Streaming] --> E[Elasticsearch] --> D[Kibana]
```

## Quick start
Needs Docker Desktop with about 6 GB of memory for containers. The first run downloads several GB.
```bash
docker compose up --build -d
docker compose logs -f spark     # watch ALERT lines
```
Open http://localhost:5601 > Dashboards > **Threat Detection SOC**.

Stop and delete the data: `docker compose down -v`

## Detection rules
| Rule | Condition | Severity |
|---|---|---|
| impossible_travel | Same user, 500+ km apart, faster than 900 km/h | critical |
| large_transfer | 500 MB or more in one transfer | high |

About 3% of generated events are attacks. After a suspicious login, the user's next login from home can alert too (the return trip).

## Tests
```bash
python3 -m unittest discover tests
```

## Limitations
Single node, no authentication (localhost only), and travel state is held in Spark driver memory, so it resets on restart. Not for production.

## What to build
- [x] Python script that generates fake login events
- [ ] Kafka and Spark streaming pipeline (built, not yet run)
- [x] Rules for impossible travel and large transfers
- [ ] Live Kibana dashboard (built, not yet run)
