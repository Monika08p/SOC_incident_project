# simulate.py
import json, random, time, datetime, os

OUT = "logs.json"
USERS = ["alice","bob","charlie","dave"]
HOSTS = ["server1","server2","db1","app1","backup1"]
IPS = ["10.0.0.5","203.0.113.10","198.51.100.5","77.22.10.44","45.66.77.88"]

EVENTS = [
    # event_type, relative weight
    ("login_fail", 6),
    ("login_success", 2),
    ("priv_change", 1),
    ("file_access", 3),
    ("host_access", 3),
    ("port_scan", 1),
    ("malware_write", 1),
    ("c2_heartbeat", 1),
    ("data_exfil", 0.5),
]

FILES = ["/etc/passwd","/etc/shadow","/home/alice/secrets.txt","/var/www/html/index.php"]
MALWARE_FILENAMES = ["suspicious.exe","ransom_dropper.exe","coinminer.bin"]

def weighted_choice(choices):
    total = sum(w for _,w in choices)
    r = random.random() * total
    upto = 0
    for k,w in choices:
        if upto + w >= r:
            return k
        upto += w
    return choices[-1][0]

def generate_event():
    et = weighted_choice(EVENTS)
    user = random.choice(USERS)
    now = datetime.datetime.utcnow().isoformat() + "Z"
    rec = {"timestamp": now, "user": user, "host": random.choice(HOSTS)}

    if et == "login_fail":
        rec["event_type"] = "login_attempt"
        rec["status"] = "failed"
        rec["src_ip"] = random.choice(IPS)
    elif et == "login_success":
        rec["event_type"] = "login_attempt"
        rec["status"] = "success"
        rec["src_ip"] = random.choice(IPS)
    elif et == "priv_change":
        rec["event_type"] = "priv_change"
        rec["detail"] = "uid->0 or sudo granted"
    elif et == "file_access":
        rec["event_type"] = "file_access"
        rec["file"] = random.choice(FILES)
    elif et == "host_access":
        rec["event_type"] = "accessed_host"
        rec["host_target"] = random.choice(HOSTS)
    elif et == "port_scan":
        rec["event_type"] = "port_scan"
        rec["port"] = random.choice([21,22,23,80,443,3389,8080,3306])
    elif et == "malware_write":
        rec["event_type"] = "malware_write"
        rec["file"] = random.choice(MALWARE_FILENAMES)
        rec["src_ip"] = random.choice(IPS)
    elif et == "c2_heartbeat":
        rec["event_type"] = "c2_heartbeat"
        rec["dst_ip"] = random.choice(IPS)
    elif et == "data_exfil":
        rec["event_type"] = "data_exfil"
        rec["file_count"] = random.randint(5,20)
        rec["dst_ip"] = random.choice(IPS)

    return rec

def append_event(path=OUT):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = []
    data.append(generate_event())
    # keep last 1000 events
    data = data[-1000:]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

if __name__ == "__main__":
    print("Starting live simulator. Will append an event every 1s (stop with Ctrl+C).")
    while True:
        append_event()
        print("Appended event. Total events in logs.json will grow up to limit.")
        time.sleep(1)
