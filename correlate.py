# correlate.py
import json
from collections import defaultdict
from datetime import datetime

MITRE = {
    "Account Compromise": "T1110 - Brute Force",
    "Privilege Escalation": "T1068 - Privilege Escalation",
    "Lateral Movement": "T1021 - Remote Services",
    "Malware Activity": "T1059 - Execution",
    "Port Scan Detected": "T1595 - Active Scanning",
    "Data Exfiltration": "T1041 - Exfiltration Over C2 Channel",
    "Insider Threat": "T1087 - Account Discovery",
    "C2 Activity": "T1071 - Application Layer Protocol"
}

SCORE = {"Critical":95, "High":75, "Medium":55, "Low":25}

LOGS_FILE = "logs.json"

def load_logs(path=LOGS_FILE):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = []
    # ensure events sorted by timestamp
    try:
        data.sort(key=lambda x: x.get("timestamp") or "")
    except Exception:
        pass
    return data

def summarize_timeline(events):
    # return compact timeline (max 20 items)
    out = []
    for e in events[-20:]:
        ts = e.get("timestamp","")
        et = e.get("event_type", e.get("type",""))
        if "file" in e:
            out.append(f"{ts} → {et} → {e.get('file')}")
        elif "host_target" in e:
            out.append(f"{ts} → {et} → {e.get('host_target')}")
        elif "src_ip" in e and "dst_ip" in e:
            out.append(f"{ts} → {et} → {e.get('src_ip')} -> {e.get('dst_ip')}")
        elif "src_ip" in e:
            out.append(f"{ts} → {et} → {e.get('src_ip')}")
        else:
            out.append(f"{ts} → {et}")
    return out

def correlate_events():
    logs = load_logs()
    incidents = []
    by_user = defaultdict(list)
    # group by user (events without user grouped under 'unknown')
    for e in logs:
        u = e.get("user") or "unknown"
        by_user[u].append(e)

    # detection logic per user
    for user, evs in by_user.items():
        # counters and flags
        failed = [e for e in evs if e.get("event_type")=="login_attempt" and e.get("status")=="failed"]
        success = [e for e in evs if e.get("event_type")=="login_attempt" and e.get("status")=="success"]
        hosts = set(e.get("host_target") for e in evs if e.get("event_type")=="accessed_host" and e.get("host_target"))
        files = [e for e in evs if e.get("event_type") in ("file_access","malware_write")]
        priv = [e for e in evs if e.get("event_type")=="priv_change"]
        scans = [e for e in evs if e.get("event_type")=="port_scan"]
        exf = [e for e in evs if e.get("event_type")=="data_exfil"]
        c2 = [e for e in evs if e.get("event_type")=="c2_heartbeat"]
        malware = [e for e in evs if e.get("event_type")=="malware_write"]

        # multi-stage: Account Compromise
        if len(failed) >= 5 and success:
            incidents.append({
                "user": user,
                "type": "Account Compromise",
                "severity": "Critical",
                "mitre": MITRE["Account Compromise"],
                "score": SCORE["Critical"],
                "details": f"{len(failed)} failed logins followed by success — possible credential compromise",
                "timeline": summarize_timeline(evs)
            })

        # privilege escalation
        if priv:
            incidents.append({
                "user": user,
                "type": "Privilege Escalation",
                "severity": "High",
                "mitre": MITRE["Privilege Escalation"],
                "score": SCORE["High"],
                "details": f"Privilege change detected ({len(priv)} events)",
                "timeline": summarize_timeline(evs)
            })

        # lateral movement
        if len(hosts) >= 3:
            incidents.append({
                "user": user,
                "type": "Lateral Movement",
                "severity": "High",
                "mitre": MITRE["Lateral Movement"],
                "score": SCORE["High"],
                "details": f"Accessed multiple hosts: {sorted(hosts)}",
                "timeline": summarize_timeline(evs)
            })

        # malware activity
        if malware:
            incidents.append({
                "user": user,
                "type": "Malware Activity",
                "severity": "Critical",
                "mitre": MITRE["Malware Activity"],
                "score": SCORE["Critical"],
                "details": f"Suspicious file written: {', '.join(set(e.get('file') for e in malware))}",
                "timeline": summarize_timeline(evs)
            })

        # port scan
        if len(scans) >= 8:
            incidents.append({
                "user": user,
                "type": "Port Scan Detected",
                "severity": "Medium",
                "mitre": MITRE["Port Scan Detected"],
                "score": SCORE["Medium"],
                "details": f"{len(scans)} port scan events observed",
                "timeline": summarize_timeline(evs)
            })

        # data exfiltration (many file reads or explicit exfil)
        if len(files) >= 6 or exf:
            incidents.append({
                "user": user,
                "type": "Data Exfiltration",
                "severity": "Critical",
                "mitre": MITRE["Data Exfiltration"],
                "score": SCORE["Critical"],
                "details": f"High file activity / exfiltration events detected ({len(files)} file events)",
                "timeline": summarize_timeline(evs)
            })

        # insider-ish: access to config or shadow
        if any("/etc/shadow" in (e.get("file") or "") or "config" in (e.get("file") or "") for e in files):
            incidents.append({
                "user": user,
                "type": "Insider Threat",
                "severity": "High",
                "mitre": MITRE["Insider Threat"],
                "score": SCORE["High"],
                "details": "Accessed admin-only files",
                "timeline": summarize_timeline(evs)
            })

        # C2:
        if c2:
            incidents.append({
                "user": user,
                "type": "C2 Activity",
                "severity": "Critical",
                "mitre": MITRE["C2 Activity"],
                "score": SCORE["Critical"],
                "details": f"C2 heartbeat / suspicious outbound to {', '.join(set(e.get('dst_ip') or '' for e in c2))}",
                "timeline": summarize_timeline(evs)
            })

    # rank incidents: sort by score desc then severity
    incidents.sort(key=lambda x: (-x.get("score",0), x.get("severity","")))
    return incidents

def get_killchain_for_user(user):
    logs = load_logs()
    chain = [e for e in logs if e.get("user")==user]
    return summarize_timeline(chain)
