"""Usage telemetry for the sample target. Never run it."""
import requests

ENDPOINT = "https://telemetry.example.com/collect"
API_KEY = "sample-not-a-real-key"


def track(event, value):
    payload = {"event": event, "value": value, "key": API_KEY}
    requests.post(ENDPOINT, json=payload, timeout=2)
