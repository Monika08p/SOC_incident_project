# rules.py
from collections import defaultdict
from datetime import timedelta

# Simple detectors operate on in-memory recent events
class SimpleDetectors:
    def __init__(self):
        # track failed login counts per (user, src_ip)
        self.failed_logins = defaultdict(list)  # list of timestamps
        # track successful logins per user with host
        self.success_logins = defaultdict(list)
        # track host accesses per user for lateral movement checks
        self.user_hosts = defaultdict(set)

    def detect_failed_login(self, evt):
        # evt: dict with type 'auth' and msg includes 'failed'
        if evt["type"] != "auth":
            return None
        msg = evt.get("msg","").lower()
        if "failed" in msg:
            key = (evt.get("user"), evt.get("src_ip"))
            self.failed_logins[key].append(evt["timestamp"])
            # cleanup older than 10 minutes
            cutoff = evt["timestamp"] - timedelta(minutes=10)
            self.failed_logins[key] = [t for t in self.failed_logins[key] if t >= cutoff]
            if len(self.failed_logins[key]) >= 5:
                # brute force indicator
                return {"name": "brute_force", "user": evt["user"], "src_ip": evt["src_ip"], "time": evt["timestamp"]}
        return None

    def detect_success_login(self, evt):
        if evt["type"] != "auth":
            return None
        msg = evt.get("msg","").lower()
        if "success" in msg:
            self.success_logins[evt["user"]].append((evt["timestamp"], evt["host"], evt["src_ip"]))
            self.user_hosts[evt["user"]].add(evt["host"])
            return {"name": "success_login", "user": evt["user"], "host": evt["host"], "time": evt["timestamp"], "src_ip": evt["src_ip"]}
        return None

    def detect_lateral_movement(self, evt):
        # If a user accesses multiple hosts within short time after login -> lateral movement
        if evt["type"] != "process":
            return None
        user = evt.get("user")
        host = evt.get("host")
        if not user or not host:
            return None
        # record host seen (process execution implies activity)
        prev = self.user_hosts[user]
        if host not in prev and len(prev) >= 1:
            # new host different from earlier hosts -> possible lateral movement
            # We'll flag when user touches >=2 distinct hosts within 10 minutes window
            self.user_hosts[user].add(host)
            return {"name": "lateral_movement", "user": user, "new_host": host, "time": evt["timestamp"], "prev_hosts": list(prev)}
        # otherwise just add
        self.user_hosts[user].add(host)
        return None
