# Mini SOC - Security Event Monitoring and Detection Lab



A lightweight Security Operations Centre (SOC) monitoring lab built with PowerShell and Python. The project collects Windows Security events, analyses authentication activity, identifies suspicious login patterns, and generates structured incident investigation reports.



\## Project Overview



This project demonstrates a basic security monitoring workflow using locally collected Windows Security logs.



It focuses on authentication monitoring, rule-based detection, event correlation, incident reporting, and automated testing.



\*\*Note:\*\* This is an educational security monitoring lab, not a production SIEM or a replacement for enterprise security monitoring platforms.



\## Architecture



```text

Windows Security Event Log

&#x20;         |

&#x20;         v

PowerShell Log Collector

&#x20;         |

&#x20;         v

security\_events.json

&#x20;         |

&#x20;         v

Python Detection Engine

&#x20;         |

&#x20;         +----------------------+

&#x20;         |                      |

&#x20;         v                      v

&#x20;  Event Analysis          Detection Rules

&#x20;                                |

&#x20;                                v

&#x20;                        Security Alerts

&#x20;                                |

&#x20;                                v

&#x20;                        Incident Reporter

&#x20;                                |

&#x20;                                v

&#x20;                        Incident Reports

```



\## Technology Stack



\- PowerShell – Windows Security event collection

\- Python 3.11 – Event processing and detection logic

\- JSON – Security event storage

\- Python unittest – Automated detection testing

\- Git – Version control



\## Implemented Features



\### 1. Windows Security Event Collection



A PowerShell collector retrieves Windows Security events from the previous 24 hours.



Monitored event IDs:



| Event ID | Description |

|---|---|

| 4624 | Successful logon |

| 4625 | Failed logon |



The collector extracts relevant event data and stores it in JSON format.



\### 2. Authentication Event Analysis



The Python detection engine:



\- Parses collected authentication events.

\- Counts successful and failed login events.

\- Summarises successful logon types.

\- Extracts source IP addresses and target account information.

\- Analyses repeated authentication failures.



\### 3. Detection Rules



\*\*Rule 1 – Repeated Failed Login Attempts\*\*



Detects at least five failed login attempts associated with the same source IP address and target account within a 10-minute window.



\*\*Rule 2 – Successful Login Following Repeated Failures\*\*



Correlates a successful login with previous repeated failed login attempts when the source IP and target account match within the configured detection window.



These rules generate alerts for further investigation. They do not independently prove malicious activity or account compromise.



\### 4. Incident Reporting



The incident reporting module generates structured reports containing:



\- Unique incident ID

\- Severity classification

\- Source IP address

\- Target account

\- Authentication attempt count

\- Detection timestamps

\- Detection evidence

\- Recommended analyst actions

\- Incident investigation status



Synthetic test incidents are explicitly labelled as simulated data.



\### 5. Automated Testing



The detection engine is validated using Python's built-in `unittest` framework.



The current test suite contains 10 passing tests covering:



\- Repeated failed login detection

\- Detection time-window validation

\- Different source IP addresses

\- Different target accounts

\- Invalid source IP addresses

\- Successful login correlation

\- Alert investigation details



\## Project Structure



```text

mini-soc-security-monitoring-lab/

│

├── src/

│   ├── collect\_security\_logs.ps1

│   ├── detection\_engine.py

│   ├── incident\_report.py

│   └── demo\_incident.py

│

├── tests/

│   └── test\_detection\_engine.py

│

├── logs/

│   └── security\_events.json

│

├── reports/

│

├── docs/

│

├── .gitignore

└── README.md

```



Generated security logs and reports are excluded from version control.



\## Setup and Execution



\### Requirements



\- Windows 10 or Windows 11

\- Python 3.11

\- PowerShell



\### 1. Clone the repository



```powershell

git clone <YOUR\_GITHUB\_REPOSITORY\_URL>

cd mini-soc-security-monitoring-lab

```



\### 2. Collect Windows Security Events



Open PowerShell as Administrator and run:



```powershell

powershell -NoProfile -ExecutionPolicy Bypass -File .\\src\\collect\_security\_logs.ps1

```



The collector creates:



```text

logs/security\_events.json

```



\### 3. Analyse Security Events



```powershell

py -3.11 .\\src\\detection\_engine.py

```



\### 4. Generate Incident Report



```powershell

py -3.11 .\\src\\incident\_report.py

```



A report is generated when the collected events contain a detection.



\### 5. Run the Simulated Incident Demonstration



```powershell

py -3.11 .\\src\\demo\_incident.py

```



This demonstrates both detection-report scenarios using synthetic data. It does not create real security incidents.



\### 6. Run Automated Tests



```powershell

py -3.11 -m unittest discover -s tests -v

```



\## Current Lab Observations



During one local collection session, the collector retrieved 360 successful logon events (Event ID 4624).



The captured dataset contained:



\- 360 successful logon events

\- 11 interactive logons (Logon Type 2)

\- 349 service logons (Logon Type 5)

\- 0 failed logon events (Event ID 4625)



No repeated failed-login alerts were generated from that dataset.



The detection rules were separately validated using synthetic test cases.



These observations describe one local collection session, not a general security assessment of the machine.



\## Limitations



\- Monitors selected Windows authentication events only.

\- Uses local JSON files rather than a centralised SIEM platform.

\- Detection is rule-based, not machine-learning-based.

\- No live alert forwarding or automated incident response.

\- Alerts require human investigation.

\- Event availability depends on Windows audit configuration and permissions.



\## Future Improvements



\- Add additional Windows security event detection rules.

\- Integrate a centralised log management platform.

\- Add a dashboard for authentication trends and security alerts.

\- Implement alert prioritisation and investigation tracking.

\- Extend monitoring to additional endpoint and network telemetry.



\## Disclaimer



This project is intended for educational purposes and authorised security monitoring.



Synthetic incidents are used to validate detection logic. They must not be represented as real security incidents.


## Project Evidence

### 1. Windows Security Event Analysis

Real Windows Security Event Log analysis.

[View Detection Analysis](screenshots/detection-analysis.txt)

### 2. Incident Detection and Reporting

Simulated brute-force detection and successful-login correlation scenarios.

[View Incident Reports](screenshots/incident-detection.txt)

### 3. Automated Testing

10 automated unit tests covering detection rules and edge cases.

[View Test Results](screenshots/test-results.txt)


