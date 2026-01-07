import json
import os
from typing import List, Dict, Any

class LogIngestor:
    """
    Responsible for ingesting, validating, and normalizing log data.
    Simulates a SIEM log collector.
    """
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.logs: List[Dict[str, Any]] = []

    def ingest(self) -> List[Dict[str, Any]]:
        """Reads logs from the file system."""
        if not os.path.exists(self.filepath):
            raise FileNotFoundError(f"Log file not found at: {self.filepath}")

        try:
            with open(self.filepath, 'r') as f:
                raw_data = json.load(f)
            
            # Validate and filter
            self.logs = [entry for entry in raw_data if self._validate(entry)]
            return self.logs
            
        except json.JSONDecodeError:
            print(f"[!] Critical: Failed to parse JSON from {self.filepath}")
            return []
        except Exception as e:
            print(f"[!] Error reading logs: {e}")
            return []

    def _validate(self, log: Dict[str, Any]) -> bool:
        """Ensures log entry has the necessary schema."""
        required_fields = ["timestamp", "event_type", "username", "source_ip"]
        return all(field in log for field in required_fields)
