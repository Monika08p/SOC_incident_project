# ingest.py
import json
from dateutil import parser

def parse_log_line(line):
    """
    Input: a JSON string for one log event
    Expected fields:
      - timestamp (ISO8601)
      - type (auth/process/network)
      - user
      - src_ip
      - dest_ip
      - msg / detail
      - host
      - extra (dict)
    Returns a normalized dict with datetime object.
    """
    obj = json.loads(line)
    # Normalize required fields
    evt = {
        "timestamp": parser.parse(obj.get("timestamp")),
        "type": obj.get("type"),
        "user": obj.get("user"),
        "src_ip": obj.get("src_ip"),
        "dest_ip": obj.get("dest_ip"),
        "msg": obj.get("msg", ""),
        "host": obj.get("host"),
        "extra": obj.get("extra", {})
    }
    return evt
