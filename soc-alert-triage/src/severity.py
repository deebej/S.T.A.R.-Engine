class SeverityScorer:
    """
    Calculates dynamic severity scores based on threat context.
    Demonstrates risk-based logic over static alerting.
    """
    
    BASE_SCORES = {
        "Brute Force Attempt": 50,
        "Suspicious Successful Login": 75,
        "Privilege Escalation": 90
    }

    def assess(self, alert_type: str, user_context: str) -> str:
        score = self.BASE_SCORES.get(alert_type, 20)

        # Contextual Risk Multipliers
        # If the affected user is privileged, risk increases
        if "admin" in user_context.lower() or "root" in user_context.lower():
            score += 30  # High value target
        
        return self._rank_score(score)

    def _rank_score(self, score: int) -> str:
        if score >= 90: return "CRITICAL"
        if score >= 70: return "HIGH"
        if score >= 40: return "MEDIUM"
        return "LOW"
