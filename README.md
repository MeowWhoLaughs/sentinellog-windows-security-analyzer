# SentinelLog

**A Python-based Windows Security Event Log analyzer for detecting suspicious authentication activity.**

SentinelLog analyzes Windows authentication events to identify repeated failed logins, possible brute-force patterns, and account lockouts, then summarizes the findings in JSON security reports.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Windows-Security%20Logs-0078D6?logo=windows&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

---

## Table of Contents

- [Features](#features)
- [Windows Event IDs](#windows-event-ids)
- [Technologies](#technologies)
- [Installation](#installation)
- [Usage](#usage)
- [Windows Log Collection](#windows-log-collection)
- [Detection Logic](#detection-logic)
- [Limitations](#limitations)
- [Security and Privacy](#security-and-privacy)
- [Future Improvements](#future-improvements)
- [AI Assistance](#ai-assistance)
- [Author](#author)

---

## Features

- Analyze Windows authentication events
- Detect repeated failed login attempts
- Identify possible brute-force patterns
- Detect Windows account lockout events
- Count successful and failed logins
- Generate JSON security reports
- Configure detection thresholds and time windows
- Export real Windows Security logs using PowerShell

## Windows Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4740 | Account locked out |

## Technologies

- Python 3.11+
- PowerShell
- Windows Event Viewer
- CSV
- JSON
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone https://github.com/MeowWhoLaughs/sentinellog-windows-security-analyzer
```

Enter the project directory:

```bash
cd sentinellog-windows-security-analyzer
```

No third-party Python packages are required.

## Usage

Run with sample logs:

```bash
python main.py
```

Analyze a custom CSV file:

```bash
python main.py --input data/windows_logs.csv
```

Customize detection (threshold in failed attempts, window in minutes):

```bash
python main.py --threshold 5 --window 10
```

Run automated tests:

```bash
python -m unittest -v
```

## Windows Log Collection

Run PowerShell as Administrator if necessary:

```powershell
powershell -ExecutionPolicy Bypass -File .\export_windows_logs.ps1
```

This exports selected Windows Security events from the previous seven days.

## Detection Logic

1. Failed authentication events are grouped by source IP address.
2. A sliding time window is used to identify repeated failures.
3. The default threshold is **five failed attempts within ten minutes**.

## Limitations

- Detection is based on configured rules.
- Events with missing source IP addresses cannot be grouped by IP.
- Alerts indicate suspicious patterns, not confirmed attacks.
- Event collection depends on Windows logging permissions and available audit records.
- This initial version does not perform automatic blocking or remediation.

## Security and Privacy

Use only authorized security logs.

Sanitize usernames, IP addresses, and other sensitive information before sharing reports.

## Future Improvements

- [ ] HTML security dashboard
- [ ] Additional Windows event IDs
- [ ] EVTX file parsing
- [ ] Geolocation enrichment for public IPs
- [ ] Alert correlation and anomaly detection
- [ ] SIEM integration

## AI Assistance

AI tools were used as development assistants for code explanations, debugging support, documentation, and learning.

The project was reviewed, tested, and developed through hands-on implementation and an understanding of the underlying cybersecurity concepts.

## Author

**MeowWhoLaughs**

*Cybersecurity Portfolio Project*
