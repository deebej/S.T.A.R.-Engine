import json
from typing import List, Dict, Any

class ReportGenerator:
    """
    Handles output formatting for the Analyst Console and JSON exports.
    """
    def __init__(self, alerts: List[Dict[str, Any]]):
        self.alerts = alerts

    def print_console_report(self):
        print("\n" + "="*80)
        print(f"{'SOC AUTOMATION LAB - THREAT INTELLIGENCE REPORT':^80}")
        print("="*80 + "\n")
        
        if not self.alerts:
            print("[*] No high-confidence threats detected. System status: GREEN.")
            return

        print(f"[*] Analysis Complete. {len(self.alerts)} Incidents Identified.\n")

        for i, alert in enumerate(self.alerts, 1):
            severity_icon = "🔴" if alert['severity'] == "CRITICAL" or alert['severity'] == "HIGH" else "🟠"
            
            print(f"{'-'*80}")
            print(f"INCIDENT #{i}: {severity_icon} {alert['type'].upper()}")
            print(f"{'-'*80}")
            print(f"Severity:   {alert['severity']}")
            print(f"Source IP:  {alert['source_ip']}")
            print(f"Target:     {alert['user']}")
            print(f"Timeline:   {alert['timestamp']}")
            print(f"Details:    {alert['description']}")
            print(f"\n🛡️  AUTOMATED RESPONSE ACTIONS:")
            for action in alert['playbook']:
                print(f"   [{action['action'].upper()}] {action['command']}")
            print("\n")

    def export_json(self, filepath: str):
        try:
            with open(filepath, 'w') as f:
                json.dump(self.alerts, f, indent=4)
        except Exception as e:
            print(f"[!] Error exporting report: {e}")
