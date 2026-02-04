import pandas as pd
import requests

API_URL = "http://127.0.0.1:8000/analyze"

# Load your existing predictions or training data
df = pd.read_csv("data/processed_logs/predictions.csv")

# Convert rows to API format
logs = []
for _, row in df.iterrows():
    logs.append({
        "timestamp": row["timestamp"],
        "user": row["user"],
        "source_ip": row.get("source_ip", "0.0.0.0"),
        "event_type": row["event_type"],
        "message": row.get("message", ""),
        "host": row.get("host", "unknown")
    })

payload = {"logs": logs}

print("Sending logs to SOC API...")
r = requests.post(API_URL, json=payload)

print("Response:", r.status_code)
print(r.json())
