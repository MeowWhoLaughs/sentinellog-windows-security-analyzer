<CodeBlock language="markdown" editable>
# SentinelLog - Windows Security Log Analyzer


SentinelLog is a Python-based security log analysis
tool designed to identify suspicious authentication
activity from Windows Security Event Logs.
Features
- Analyze Windows authentication events.
- Detect repeated failed login attempts.
- Identify possible brute-force patterns.
- Detect Windows account lockout events.
- Count successful and failed logins.
- Generate JSON security reports.
- Configure detection thresholds and time windows.
- Export real Windows Security logs using PowerShell.
Windows Event IDs
Event ID	Description
4624	Successful logon
4625	Failed logon
4740	Account locked out

Technologies
- Python 3.11+
- PowerShell
- Windows Event Viewer
- CSV
- JSON
- Git and GitHub
Installation
Clone the repository:

git clone https://github.com/MeowWhoLaughs/sentinellog-windows-security-analyzer

Enter the project directory:

cd sentinellog-windows-security-analyzer

No third-party Python packages are required.
Usage
Run with sample logs:

python main.py

Analyze a custom CSV file:

python main.py --input data/windows_logs.csv

Customize detection:

python main.py --threshold 5 --window 10

Run automated tests:

python -m unittest -v
Windows Log Collection
Run PowerShell as Administrator if necessary:

powershell -ExecutionPolicy Bypass -File .\export_windows_logs.ps1

This exports selected Windows Security events
from the previous seven days.
Detection Logic
The application groups failed authentication
events by source IP.

It uses a sliding time window to identify
repeated failures.

The default threshold is five failed attempts
within ten minutes.
Limitations
- Detection is based on configured rules.
- Missing source IP addresses cannot be grouped
  by IP.
- Alerts indicate suspicious patterns, not
  confirmed attacks.
- Event collection depends on Windows logging
  permissions and available audit records.
- This initial version does not perform
  automatic blocking or remediation.
Security and Privacy
Use only authorized security logs.

Sanitize usernames, IP addresses and other
sensitive information before sharing reports.
Future Improvements
- HTML security dashboard.
- Additional Windows event IDs.
- EVTX file parsing.
- Geolocation enrichment for public IPs.
- Alert correlation and anomaly detection.
- SIEM integration.

AI Assistance

AI tools were used as development assistants for code explanations, debugging support, documentation and learning.
The project was reviewed, tested and developed through hands-on implementation and understanding of the underlying cybersecurity concepts.

Author
MeowWhoLaughs

Cybersecurity Portfolio Project
</CodeBlock>
