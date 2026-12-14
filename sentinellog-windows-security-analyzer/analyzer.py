import csv
import ipaddress

from collections import Counter, defaultdict
from datetime import datetime, timedelta


FAILED_LOGON = "4625"
SUCCESSFUL_LOGON = "4624"
ACCOUNT_LOCKOUT = "4740"


def load_logs(file_path):

    events = []

    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:

        reader = csv.DictReader(file, delimiter=",")

        required_columns = {
            "timestamp",
            "event_id",
            "username",
            "source_ip",
            "message"
        }

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError("CSV is missing required columns.")

        for row in reader:

            timestamp = datetime.fromisoformat(
                row["timestamp"].strip().replace("Z", "+00:00")
            )

            source_ip = row["source_ip"].strip()

            if source_ip:
                try:
                    source_ip = str(ipaddress.ip_address(source_ip))
                except ValueError:
                    source_ip = ""

            events.append({
                "timestamp": timestamp,
                "event_id": row["event_id"].strip(),
                "username": row["username"].strip(),
                "source_ip": source_ip,
                "message": row["message"].strip()
            })

    return events


def analyze_logs(events, threshold=5, window_minutes=10):

    event_counts = Counter()
    failed_by_ip = defaultdict(list)
    alerts = []

    for event in events:

        event_id = event["event_id"]

        event_counts[event_id] += 1

        if event_id == FAILED_LOGON and event["source_ip"]:
            failed_by_ip[event["source_ip"]].append(
                event["timestamp"]
            )

        if event_id == ACCOUNT_LOCKOUT:
            alerts.append({
                "type": "ACCOUNT_LOCKOUT",
                "severity": "MEDIUM",
                "username": event["username"],
                "timestamp": event["timestamp"].isoformat(),
                "description": "A Windows account was locked out."
            })

    for ip_address, timestamps in failed_by_ip.items():

        timestamps.sort()

        left = 0
        maximum_attempts = 0
        detection_window = None

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > timedelta(minutes=window_minutes)
            ):
                left += 1

            current_attempts = right - left + 1

            if current_attempts > maximum_attempts:
                maximum_attempts = current_attempts
                detection_window = (
                    timestamps[left],
                    timestamps[right]
                )

        if maximum_attempts >= threshold:

            alerts.append({
                "type": "POSSIBLE_BRUTE_FORCE",
                "severity": "HIGH",
                "source_ip": ip_address,
                "failed_attempts": maximum_attempts,
                "window_minutes": window_minutes,
                "first_attempt": detection_window[0].isoformat(),
                "last_attempt": detection_window[1].isoformat(),
                "description": (
                    "Repeated failed logins from the same IP "
                    "within the configured time window."
                )
            })

    return {
        "total_events": len(events),
        "failed_logins": event_counts[FAILED_LOGON],
        "successful_logins": event_counts[SUCCESSFUL_LOGON],
        "account_lockouts": event_counts[ACCOUNT_LOCKOUT],
        "alerts": alerts
    }
