import json

logs = []  # empty file to start fresh

with open("data/logs.jsonl", "w", encoding="utf-8") as f:
    for log in logs:
        f.write(json.dumps(log) + "\n")

print("Logs reset!")
