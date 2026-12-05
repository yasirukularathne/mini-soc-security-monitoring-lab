from incident_report import generate_incident_report

print("MINI SOC - INCIDENT REPORT DEMONSTRATION")
print("=" * 55)

# DEMO 1: Repeated failed login attempts
failed_login_alert = {
    "severity": "HIGH",
    "source_ip": "192.168.1.50",
    "usernames": ["test_user"],
    "attempt_count": 5,
    "start_time": "2026-12-05T20:01:00+05:30",
    "end_time": "2026-12-05T20:05:00+05:30",
    "time_window_minutes": 10,
    "description": "Repeated failed login attempts detected",
}

print("\n[DEMO 1] Repeated Failed Login Attempts")
print("WARNING: SIMULATED TEST DATA")

generate_incident_report(
    failed_login_alert,
    simulated=True
)

# DEMO 2: Successful login after repeated failures
correlated_login_alert = {
    "severity": "HIGH",
    "source_ip": "192.168.1.50",
    "usernames": ["test_user"],
    "attempt_count": 5,
    "start_time": "2026-12-05T20:01:00+05:30",
    "end_time": "2026-12-05T20:05:00+05:30",
    "successful_login_time": "2026-12-05T20:07:00+05:30",
    "time_window_minutes": 10,
    "description": (
        "Successful login detected after repeated failed login attempts"
    ),
}

print("\n[DEMO 2] Successful Login Following Repeated Failures")
print("WARNING: SIMULATED TEST DATA")

generate_incident_report(
    correlated_login_alert,
    simulated=True
)

print("\nBoth simulated incident-report demonstrations completed.")