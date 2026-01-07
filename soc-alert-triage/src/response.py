from typing import List, Dict

class ResponseMapper:
    """
    Maps detected threats to technical response actions.
    Simulates a SOAR (Security Orchestration, Automation, and Response) workflow.
    """
    
    def get_playbook(self, alert_type: str, ip: str, user: str) -> List[Dict[str, str]]:
        playbooks = {
            "Brute Force Attempt": [
                {"action": "block_ip", "command": f"firewall-cmd --zone=public --add-rich-rule='rule family=ipv4 source address={ip} reject'"},
                {"action": "account_audit", "command": f"Get-ADUser -Identity '{user}' -Properties LockedOut | Select-Object LockedOut"},
                {"action": "threat_intel", "command": f"curl -X GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}"}
            ],
            "Suspicious Successful Login": [
                {"action": "revoke_session", "command": f"Revoke-AzureADUserAllRefreshToken -ObjectId '{user}'"},
                {"action": "reset_cred", "command": f"Set-ADAccountPassword -Identity '{user}' -Reset -NewPassword $SecureString"},
                {"action": "isolate_host", "command": f"Get-NetFirewallRule -DisplayGroup 'Remote Desktop' | Disable-NetFirewallRule"}
            ]
        }
        return playbooks.get(alert_type, [{"action": "manual_triage", "command": "Notify Tier 2 Analyst"}])
