from collections import defaultdict
from typing import List, Dict, Any
from .severity import SeverityScorer
from .response import ResponseMapper

class DetectionEngine:
    """
    Core logic engine for identifying anomalies and threats.
    """
    
    FAILED_LOGIN_THRESHOLD = 5
    
    def __init__(self, logs: List[Dict[str, Any]]):
        self.logs = logs
        self.alerts: List[Dict[str, Any]] = []
        self.scorer = SeverityScorer()
        self.responder = ResponseMapper()
        
    def run_detection(self) -> List[Dict[str, Any]]:
        """Orchestrates all detection rules."""
        self._detect_brute_force()
        self._detect_credential_stuffing()
        return self.alerts

    def _detect_brute_force(self):
        """Rule: High volume of failed login attempts from a single IP."""
        # Track both count AND set of targeted users per IP
        ip_tracker = defaultdict(lambda: {"count": 0, "users": set()})
        
        for log in self.logs:
            if log['event_type'] == 'login_failed':
                ip_tracker[log['source_ip']]["count"] += 1
                ip_tracker[log['source_ip']]["users"].add(log['username'])
        
        for ip, data in ip_tracker.items():
            count = data["count"]
            users = data["users"]
            
            if count > self.FAILED_LOGIN_THRESHOLD:
                alert_type = "Brute Force Attempt"
                
                # Check if high-value targets were involved
                user_context = "multiple_users"
                if any(u.lower() in ['admin', 'root', 'administrator'] for u in users):
                    user_context = "admin"
                
                severity = self.scorer.assess(alert_type, user_context)
                playbook = self.responder.get_playbook(alert_type, ip, f"{len(users)} Users Targeted")
                
                self.alerts.append({
                    "timestamp": "Aggregated",
                    "type": alert_type,
                    "source_ip": ip,
                    "user": f"Multiple ({len(users)} accounts including {', '.join(list(users)[:3])})",
                    "severity": severity,
                    "description": f"Detected {count} failed login attempts from a single source.",
                    "playbook": playbook
                })

    def _detect_credential_stuffing(self):
        """
        Rule: A successful login immediately following multiple failures.
        Indicative of an attacker finally guessing the correct password.
        """
        # Sort logs by IP, then Timestamp to reconstruct session history
        sorted_logs = sorted(self.logs, key=lambda x: (x['source_ip'], x['timestamp']))
        
        current_ip = None
        failed_count = 0
        
        for log in sorted_logs:
            if log['source_ip'] != current_ip:
                current_ip = log['source_ip']
                failed_count = 0 # Reset counter for new IP
            
            if log['event_type'] == 'login_failed':
                failed_count += 1
            elif log['event_type'] == 'login_success':
                # If we see success after failures, trigger alert
                if failed_count >= 2:
                    alert_type = "Suspicious Successful Login"
                    severity = self.scorer.assess(alert_type, log['username'])
                    playbook = self.responder.get_playbook(alert_type, log['source_ip'], log['username'])
                    
                    self.alerts.append({
                        "timestamp": log['timestamp'],
                        "type": alert_type,
                        "source_ip": log['source_ip'],
                        "user": log['username'],
                        "severity": severity,
                        "description": f"Successful login detected after {failed_count} failed attempts (Potential Credential Stuffing).",
                        "playbook": playbook
                    })
                # Reset after a success
                failed_count = 0
