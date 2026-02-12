# engine.py
import json
from datetime import timedelta
from rules import SimpleDetectors

class CorrelationEngine:
    def __init__(self, incident_store_path="data/incidents.json"):
        self.detector = SimpleDetectors()
        self.recent_indicators = []  # store recent indicators with timestamps
        self.incident_store_path = incident_store_path
        # load existing incidents file or create empty
        try:
            with open(self.incident_store_path, "r") as f:
                self.incidents = json.load(f)
        except Exception:
            self.incidents = []

    def process_event(self, evt):
        """
        1) Run simple detectors -> produce indicator
        2) Store indicator to recent pool
        3) Try correlation rules -> if matched, create incident
        """
        indicators = []
        # run detectors
        fi = self.detector.detect_failed_login(evt)
        if fi:
            indicators.append(fi)
        si = self.detector.detect_success_login(evt)
        if si:
            indicators.append(si)
        lm = self.detector.detect_lateral_movement(evt)
        if lm:
            indicators.append(lm)

        # Add new indicators into recent buffer
        for ind in indicators:
            self.recent_indicators.append(ind)

        # cleanup recent pool older than window (10 minutes)
        now = evt["timestamp"]
        cutoff = now - timedelta(minutes=10)
        self.recent_indicators = [i for i in self.recent_indicators if i.get("time") >= cutoff]

        # correlation rules
        incident = self.apply_correlation_rules(now)
        if incident:
            self.store_incident(incident)
            return incident
        return None

    def apply_correlation_rules(self, now):
        """
        Example rule:
        If we see a brute_force (recent) and then success_login (same user, same src_ip) and then lateral_movement within 10 minutes -> Incident: Account Compromise
        """
        # find recent indicators
        brute = [i for i in self.recent_indicators if i["name"]=="brute_force"]
        success = [i for i in self.recent_indicators if i["name"]=="success_login"]
        lateral = [i for i in self.recent_indicators if i["name"]=="lateral_movement"]

        for b in brute:
            for s in success:
                # same user and same src_ip (attacker got in)
                if b["user"] == s["user"] and b["src_ip"] == s["src_ip"]:
                    # check for lateral movement for same user after success
                    for l in lateral:
                        if l["user"] == s["user"]:
                            # build incident
                            incident = {
                                "id": f"INC-{len(self.incidents)+1}",
                                "type": "Account Compromise - Lateral Movement",
                                "severity": "HIGH",
                                "user": s["user"],
                                "src_ip": s["src_ip"],
                                "time": str(now),
                                "evidence": [b, s, l]
                            }
                            # remove used indicators to avoid duplicate incidents
                            self.recent_indicators = [i for i in self.recent_indicators if i not in (b,s,l)]
                            return incident
        return None

    def store_incident(self, incident):
        self.incidents.append(incident)
        with open(self.incident_store_path, "w") as f:
            json.dump(self.incidents, f, indent=2)
