
import sys
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

# Add src directory to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"

sys.path.insert(0, str(SRC_DIR))

from detection_engine import analyse_events


def make_event(
    event_id,
    minute,
    source_ip="192.168.1.50",
    username="test_user",
):
    """Create a synthetic Windows authentication event."""

    event_time = datetime(
        2026,
        12,
        5,
        20,
        minute,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )

    return {
        "event_id": event_id,
        "timestamp": event_time.isoformat(),
        "event_data": {
            "IpAddress": source_ip,
            "TargetUserName": username,
            "LogonType": "3",
        },
    }


def make_failed_login(minute, source_ip="192.168.1.50", username="test_user"):
    return make_event(4625, minute, source_ip, username)


def make_successful_login(
    minute,
    source_ip="192.168.1.50",
    username="test_user",
):
    return make_event(4624, minute, source_ip, username)


class TestDetectionEngine(unittest.TestCase):

    def test_repeated_failed_logins_generate_alert(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
            make_failed_login(4),
            make_failed_login(5),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 5)

    def test_fewer_than_five_attempts_do_not_alert(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 0)

    def test_attempts_outside_time_window_do_not_alert(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
            make_failed_login(12),
            make_failed_login(13),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 0)

    def test_different_ips_are_counted_separately(self):
        events = [
            make_failed_login(1, source_ip="192.168.1.10"),
            make_failed_login(2, source_ip="192.168.1.20"),
            make_failed_login(3, source_ip="192.168.1.30"),
            make_failed_login(4, source_ip="192.168.1.40"),
            make_failed_login(5, source_ip="192.168.1.50"),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 0)

    def test_alert_contains_investigation_details(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
            make_failed_login(4),
            make_failed_login(5),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        alert = alerts[0]

        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["source_ip"], "192.168.1.50")
        self.assertEqual(alert["usernames"], ["test_user"])
        self.assertEqual(alert["attempt_count"], 5)
        self.assertEqual(alert["time_window_minutes"], 10)
        self.assertIn("start_time", alert)
        self.assertIn("end_time", alert)

        self.assertEqual(
            alert["description"],
            "Repeated failed login attempts against the same account detected",
        )

    def test_different_accounts_are_counted_separately(self):
        events = [
            make_failed_login(1, username="user_a"),
            make_failed_login(2, username="user_a"),
            make_failed_login(3, username="user_a"),
            make_failed_login(4, username="user_a"),
            make_failed_login(5, username="user_b"),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 0)

    def test_invalid_source_ip_does_not_generate_alert(self):
        events = [
            make_failed_login(1, source_ip="invalid-ip"),
            make_failed_login(2, source_ip="invalid-ip"),
            make_failed_login(3, source_ip="invalid-ip"),
            make_failed_login(4, source_ip="invalid-ip"),
            make_failed_login(5, source_ip="invalid-ip"),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        self.assertEqual(len(alerts), 0)

    # NEW CORRELATION TESTS

    def test_successful_login_after_repeated_failures_generates_alert(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
            make_failed_login(4),
            make_failed_login(5),
            make_successful_login(6),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        correlation_alerts = [
            alert for alert in alerts
            if "Successful login detected" in alert["description"]
        ]

        self.assertEqual(len(correlation_alerts), 1)

        alert = correlation_alerts[0]

        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["source_ip"], "192.168.1.50")
        self.assertEqual(alert["usernames"], ["test_user"])
        self.assertEqual(alert["attempt_count"], 5)
        self.assertIn("successful_login_time", alert)

    def test_successful_login_from_different_ip_does_not_correlate(self):
        events = [
            make_failed_login(1),
            make_failed_login(2),
            make_failed_login(3),
            make_failed_login(4),
            make_failed_login(5),
            make_successful_login(
                6,
                source_ip="192.168.1.99",
            ),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        correlation_alerts = [
            alert for alert in alerts
            if "Successful login detected" in alert["description"]
        ]

        self.assertEqual(len(correlation_alerts), 0)

    def test_successful_login_for_different_account_does_not_correlate(self):
        events = [
            make_failed_login(1, username="user_a"),
            make_failed_login(2, username="user_a"),
            make_failed_login(3, username="user_a"),
            make_failed_login(4, username="user_a"),
            make_failed_login(5, username="user_a"),
            make_successful_login(6, username="user_b"),
        ]

        event_counts, logon_types, failed_logins, alerts = analyse_events(events)

        correlation_alerts = [
            alert for alert in alerts
            if "Successful login detected" in alert["description"]
        ]

        self.assertEqual(len(correlation_alerts), 0)


if __name__ == "__main__":
    unittest.main()
