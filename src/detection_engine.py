
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_DIR / "logs" / "security_events.json"
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_FILE = REPORT_DIR / "detection_report.txt"

FAILED_LOGIN_EVENT = 4625
SUCCESSFUL_LOGIN_EVENT = 4624

FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 10
SUCCESS_AFTER_FAILURE_WINDOW_MINUTES = 10

IGNORED_IPS = {"-", "::1", "127.0.0.1"}


def get_field(event_data, *names):
    """Read an event field without depending on letter casing."""
    if not isinstance(event_data, dict):
        return ""

    fields = {
        str(key).lower(): value
        for key, value in event_data.items()
    }

    for name in names:
        value = fields.get(name.lower())

        if value not in (None, ""):
            return str(value).strip()

    return ""


def parse_timestamp(value):
    """Convert an ISO timestamp into a Python datetime."""
    if not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return None


def is_valid_source_ip(value):
    """Validate an IP address and exclude local or placeholder values."""
    if not value or value in IGNORED_IPS:
        return False

    try:
        address = ip_address(value)

        return (
            not address.is_loopback
            and not address.is_unspecified
        )

    except ValueError:
        return False


def analyse_events(events):
    """Analyse Windows authentication events and generate security alerts."""

    event_counts = Counter()
    logon_types = Counter()

    failed_logins = []

    failures_by_account = defaultdict(list)
    successes_by_account = defaultdict(list)

    for event in events:
        try:
            event_id = int(event.get("event_id", 0))
        except (ValueError, TypeError):
            continue

        event_counts[event_id] += 1

        event_data = event.get("event_data", {})

        if event_id == SUCCESSFUL_LOGIN_EVENT:

            logon_type = get_field(event_data, "LogonType")

            if logon_type:
                logon_types[logon_type] += 1

            timestamp = parse_timestamp(event.get("timestamp"))

            source_ip = get_field(
                event_data,
                "IpAddress",
                "SourceNetworkAddress"
            )

            username = get_field(
                event_data,
                "TargetUserName",
                "AccountName"
            )

            if (
                timestamp
                and username
                and username.lower() != "unknown"
                and is_valid_source_ip(source_ip)
            ):
                key = (source_ip, username.lower())

                successes_by_account[key].append({
                    "timestamp": timestamp,
                    "username": username
                })

        elif event_id == FAILED_LOGIN_EVENT:

            timestamp = parse_timestamp(event.get("timestamp"))

            source_ip = get_field(
                event_data,
                "IpAddress",
                "SourceNetworkAddress"
            )

            username = get_field(
                event_data,
                "TargetUserName",
                "AccountName"
            )

            failed_logins.append(event)

            if (
                timestamp
                and username
                and username.lower() != "unknown"
                and is_valid_source_ip(source_ip)
            ):
                key = (source_ip, username.lower())

                failures_by_account[key].append({
                    "timestamp": timestamp,
                    "username": username
                })

    alerts = []

    # Rule 1: Repeated failed login attempts.
    for (source_ip, account_key), attempts in failures_by_account.items():

        attempts.sort(key=lambda item: item["timestamp"])

        for index, first_attempt in enumerate(attempts):

            start_time = first_attempt["timestamp"]

            window_end = start_time + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            matching_attempts = [
                item
                for item in attempts[index:]
                if item["timestamp"] <= window_end
            ]

            if len(matching_attempts) >= FAILED_LOGIN_THRESHOLD:

                last_failed_attempt = matching_attempts[-1]

                alert = {
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "usernames": [
                        matching_attempts[0]["username"]
                    ],
                    "attempt_count": len(matching_attempts),
                    "start_time": start_time.isoformat(),
                    "end_time": last_failed_attempt["timestamp"].isoformat(),
                    "time_window_minutes": TIME_WINDOW_MINUTES,
                    "description": (
                        "Repeated failed login attempts against "
                        "the same account detected"
                    )
                }

                alerts.append(alert)

                # Rule 2: Check whether a successful login
                # followed the repeated failed login attempts.

                successful_logins = successes_by_account.get(
                    (source_ip, account_key),
                    []
                )

                correlation_end = (
                    last_failed_attempt["timestamp"]
                    + timedelta(
                        minutes=SUCCESS_AFTER_FAILURE_WINDOW_MINUTES
                    )
                )

                matching_successes = [
                    login
                    for login in successful_logins
                    if (
                        last_failed_attempt["timestamp"]
                        <= login["timestamp"]
                        <= correlation_end
                    )
                ]

                if matching_successes:

                    matching_successes.sort(
                        key=lambda item: item["timestamp"]
                    )

                    successful_login = matching_successes[0]

                    alerts.append({
                        "severity": "HIGH",
                        "source_ip": source_ip,
                        "usernames": [
                            matching_attempts[0]["username"]
                        ],
                        "attempt_count": len(matching_attempts),
                        "start_time": start_time.isoformat(),
                        "end_time": last_failed_attempt["timestamp"].isoformat(),
                        "time_window_minutes": TIME_WINDOW_MINUTES,
                        "successful_login_time": (
                            successful_login["timestamp"].isoformat()
                        ),
                        "description": (
                            "Successful login detected after repeated "
                            "failed login attempts"
                        )
                    })

                break

    return event_counts, logon_types, failed_logins, alerts


def format_alert(alert):
    """Format an alert for a SOC analyst."""

    lines = [
        f"[{alert['severity']}] {alert['description']}",
        f"Source IP: {alert['source_ip']}",
        f"Target account(s): {', '.join(alert['usernames'])}",
        f"Failed attempts: {alert['attempt_count']}",
        f"First attempt: {alert['start_time']}",
        f"Last attempt: {alert['end_time']}",
        f"Detection window: {alert['time_window_minutes']} minutes",
    ]

    if "successful_login_time" in alert:
        lines.append(
            f"Successful login: {alert['successful_login_time']}"
        )

        lines.append(
            "Investigation priority: Review possible account compromise"
        )

    lines.append("-" * 40)

    return lines


def main():
    if not INPUT_FILE.exists():
        print(f"Input file not found: {INPUT_FILE}")
        return

    with INPUT_FILE.open("r", encoding="utf-8-sig") as file:
        events = json.load(file)

    event_counts, logon_types, failed_logins, alerts = analyse_events(
        events
    )

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    lines = [
        "MINI SOC - SECURITY EVENT ANALYSIS",
        "=" * 40,
        f"Total events analysed: {len(events)}",
        "",
        "EVENT SUMMARY",
        "-" * 40,
    ]

    for event_id, count in sorted(event_counts.items()):
        lines.append(f"Event ID {event_id}: {count}")

    lines.extend([
        "",
        "SUCCESSFUL LOGON TYPES",
        "-" * 40,
    ])

    for logon_type, count in sorted(logon_types.items()):
        lines.append(f"Logon type {logon_type}: {count}")

    lines.extend([
        "",
        "FAILED LOGIN ANALYSIS",
        "-" * 40,
        f"Failed login events: {len(failed_logins)}",
        f"Security alerts generated: {len(alerts)}",
    ])

    if alerts:
        lines.extend(["", "SECURITY ALERTS"])

        for alert in alerts:
            lines.extend(format_alert(alert))
    else:
        lines.append("No suspicious repeated failed-login patterns detected.")

    lines.extend([
        "",
        "NOTE: This is a lightweight log-analysis lab, not a "
        "production SIEM. Alerts require investigation and do not "
        "prove that an account was compromised. No alert does not "
        "guarantee that a system is free from threats."
    ])

    report = "\n".join(lines)

    REPORT_FILE.write_text(report, encoding="utf-8")

    print(report)
    print(f"\nReport saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
