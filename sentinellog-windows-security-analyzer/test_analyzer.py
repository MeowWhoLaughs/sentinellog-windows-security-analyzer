
import unittest

from datetime import datetime, timezone

from analyzer import analyze_logs


class TestSentinelLog(unittest.TestCase):

    def setUp(self):

        self.events = []

        for minute in range(5):

            self.events.append({
                "timestamp": datetime(
                    2026, 12, 14, 10, minute,
                    tzinfo=timezone.utc
                ),
                "event_id": "4625",
                "username": "Administrator",
                "source_ip": "192.168.1.50",
                "message": "Failed logon"
            })

    def test_detects_brute_force_pattern(self):

        report = analyze_logs(self.events)

        self.assertEqual(len(report["alerts"]), 1)

        self.assertEqual(
            report["alerts"][0]["type"],
            "POSSIBLE_BRUTE_FORCE"
        )

    def test_does_not_flag_below_threshold(self):

        report = analyze_logs(self.events[:4])

        self.assertEqual(len(report["alerts"]), 0)

    def test_counts_failed_logins(self):

        report = analyze_logs(self.events)

        self.assertEqual(report["failed_logins"], 5)


if __name__ == "__main__":
    unittest.main()
