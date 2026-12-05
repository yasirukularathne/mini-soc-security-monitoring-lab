from datetime import datetime
from pathlib import Path
import json
import uuid

from detection_engine import analyse_events

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"
INPUT_FILE = PROJECT_DIR / "logs" / "security_events.json"


def generate_incident_report(alert, simulated=False):
    """Generate a structured SOC incident report."""

    incident_id = (
        f"SOC-{datetime.now().strftime('%Y%m%d')}-"
        f"{uuid.uuid4().hex[:6].upper()}"
    )

    generated_time = datetime.now().astimezone().isoformat()

    severity = alert.get("severity", "UNKNOWN")
    source_ip = alert.get("source_ip", "Unknown")
    usernames = ", ".join(alert.get("usernames", []))
    attempt_count = alert.get("attempt_count", 0)
    time_window = alert.get("time_window_minutes", 10)

    description = alert.get(
        "description",
        "Suspicious authentication activity detected."
    )

    successful_login_time = alert.get("successful_login_time")

    if successful_login_time:
        classification = "Repeated Failed Logins Followed by Successful Login"
        summary = (
            "Repeated failed authentication attempts were followed "
            "by a successful login from the same source IP and account."
        )
        evidence = (
            f"{attempt_count} failed login attempts were detected, "
            f"followed by a successful login within the "
            f"{time_window}-minute detection window."
        )
        detection_rule = (
            "Repeated failed logins followed by a successful login "
            "from the same source IP and target account."
        )
    else:
        classification = "Repeated Failed Login Attempts"
        summary = (
            "Repeated failed authentication attempts were detected "
            "from the same source IP and target account."
        )
        evidence = (
            f"{attempt_count} failed login attempts were detected "
            f"within {time_window} minutes."
        )
        detection_rule = (
            f"At least 5 failed logins from one source IP and "
            f"target account within {time_window} minutes."
        )

    recommendations = [
        "Review authentication logs for the source IP.",
        "Verify whether the targeted account owner recognises the activity.",
        "Investigate successful logins associated with the alert.",
        "Review firewall and endpoint security alerts.",
        "Escalate to a senior analyst if suspicious activity is confirmed.",
    ]

    lines = [
        "SECURITY OPERATIONS CENTRE",
        "INCIDENT INVESTIGATION REPORT",
        "=" * 60,
        f"Incident ID: {incident_id}",
        f"Generated: {generated_time}",
        f"Severity: {severity}",
        f"Classification: {classification}",
        f"Evidence type: {'SIMULATED TEST DATA' if simulated else 'COLLECTED EVENT DATA'}",
        "",
        "1. INCIDENT SUMMARY",
        "-" * 60,
        summary,
        "",
        "2. OBSERVED DETAILS",
        "-" * 60,
        f"Source IP: {source_ip}",
        f"Target account(s): {usernames}",
        f"Failed attempts: {attempt_count}",
        f"First observed: {alert.get('start_time', 'Unknown')}",
        f"Last observed: {alert.get('end_time', 'Unknown')}",
        f"Detection window: {time_window} minutes",
    ]

    if successful_login_time:
        lines.append(
            f"Successful login observed: {successful_login_time}"
        )

    lines.extend([
        "",
        "3. DETECTION EVIDENCE",
        "-" * 60,
        evidence,
        f"Detection rule: {detection_rule}",
        f"Alert description: {description}",
        "",
        "4. RECOMMENDED ANALYST ACTIONS",
        "-" * 60,
    ])

    for number, recommendation in enumerate(recommendations, start=1):
        lines.append(f"{number}. {recommendation}")

    lines.extend([
        "",
        "5. INCIDENT STATUS",
        "-" * 60,
        "Status: OPEN - REQUIRES INVESTIGATION",
        "Analyst notes: Pending review.",
        "",
        "IMPORTANT",
        "-" * 60,
        "This report records a detection, not proof of a successful attack.",
        "Source IP addresses and account details require investigation.",
        "Simulated events must not be presented as real incidents.",
    ])

    report = "\n".join(lines)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_file = REPORT_DIR / f"incident_{incident_id}.txt"
    report_file.write_text(report, encoding="utf-8")

    print(report)
    print(f"\nIncident report saved to: {report_file}")

    return report


def main():
    if not INPUT_FILE.exists():
        print(f"Security event file not found: {INPUT_FILE}")
        return

    with INPUT_FILE.open("r", encoding="utf-8-sig") as file:
        events = json.load(file)

    _, _, _, alerts = analyse_events(events)

    if not alerts:
        print("No incidents detected in the collected event data.")
        print("No incident report generated.")
        return

    for alert in alerts:
        generate_incident_report(alert)


if __name__ == "__main__":
    main()