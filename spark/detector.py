import json
from urllib.request import Request, urlopen

from pyspark.sql import SparkSession

from rules import detect

# Driver memory: fine for one lab node, lost on restart.
LAST_LOGIN = {}


def bulk(docs):
    body = "".join(
        json.dumps({"index": {"_index": index, "_id": doc["event_id"]}}) + "\n" + json.dumps(doc) + "\n"
        for index, doc in docs)
    request = Request("http://elasticsearch:9200/_bulk", body.encode(),
                      {"Content-Type": "application/x-ndjson"})
    with urlopen(request, timeout=30) as response:
        if json.load(response)["errors"]:
            raise RuntimeError("Elasticsearch rejected some documents")


def process(batch, batch_id):
    events = sorted((json.loads(r.value) for r in batch.selectExpr("CAST(value AS STRING) value").collect()),
                    key=lambda e: e["timestamp"])
    docs = []
    for event in events:
        docs.append(("events", event))
        alert = detect(event, LAST_LOGIN)
        if alert:
            docs.append(("alerts", alert))
            print("ALERT", alert["rule"], alert["user"], alert["detail"], flush=True)
    if docs:
        bulk(docs)


spark = SparkSession.builder.appName("threat-detector").getOrCreate()
spark.sparkContext.setLogLevel("WARN")
(spark.readStream.format("kafka")
    .option("kafka.bootstrap.servers", "kafka:9092")
    .option("subscribe", "events")
    .option("failOnDataLoss", "false")
    .load()
    .writeStream.foreachBatch(process)
    .option("checkpointLocation", "/tmp/checkpoint")
    .trigger(processingTime="2 seconds")
    .start()
    .awaitTermination())
