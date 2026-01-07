import unittest
import sys
import os

# Add src to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.detection import DetectionEngine

class TestDetectionEngine(unittest.TestCase):
    
    def setUp(self):
        # Mock logs for testing
        self.mock_brute_force_logs = [
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:00"},
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:01"},
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:02"},
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:03"},
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:04"},
            {"event_type": "login_failed", "source_ip": "1.1.1.1", "username": "admin", "timestamp": "2025-01-01T10:00:05"}, # 6th attempt
        ]

    def test_brute_force_detection(self):
        detector = DetectionEngine(self.mock_brute_force_logs)
        alerts = detector.run_detection()
        
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['type'], "Brute Force Attempt")
        self.assertEqual(alerts[0]['source_ip'], "1.1.1.1")
        # Note: Severity might be HIGH or CRITICAL depending on user context logic in severity.py
        # admin user + Brute Force (50) + Admin Bonus (30) = 80 -> HIGH. 
        # If it was > 90 it would be CRITICAL.
        self.assertIn(alerts[0]['severity'], ["HIGH", "CRITICAL"])

if __name__ == '__main__':
    unittest.main()
