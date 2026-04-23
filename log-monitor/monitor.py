# monitor.py

import subprocess
import json
import csv
import os
import re
from datetime import datetime, timedelta

from config import (
    SECURITY_LOG,
    POWERSHELL_LOG,
    EVENT_IDS,
    LOOKBACK_HOURS,
    get_csv_report_filename,
    get_json_report_filename,
)

from detections import (
    classify_event,
    detect_failed_logon_burst,
    build_summary,
    explain_risk,
    detect_all_anomalies,
)


def run_powershell(command: str) -> str:
    result = subprocess.run(
        ["powershell", "-Command", command],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        stderr_text = result.stderr.strip()

        if (
            "NoMatchingEventsFound" in stderr_text
            or "No events were found that match the specified selection criteria" in stderr_text
        ):
            return ""

        raise RuntimeError(f"PowerShell error: {result.stderr}")

    return result.stdout


def format_time_created(raw_time):
    if isinstance(raw_time, str) and raw_time.startswith("/Date("):
        try:
            milliseconds = int(raw_time.replace("/Date(", "").replace(")/", ""))
            dt = datetime.fromtimestamp(milliseconds / 1000)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return raw_time

    return str(raw_time)


def extract_user_from_message(message: str) -> str:
    patterns = [
        r"New Account Name:\s+([^\r\n]+)",
        r"Target Account Name:\s+([^\r\n]+)",
        r"Account Name:\s+([^\r\n]+)",
        r"User:\s+([^\r\n]+)",
        r"Subject:\s+.*?Account Name:\s+([^\r\n]+)",
    ]

    ignore_values = {"-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "SYSTEM32"}

    for pattern in patterns:
        matches = re.findall(pattern, message, re.IGNORECASE | re.DOTALL)
        for candidate in matches:
            cleaned = candidate.strip()
            if cleaned and cleaned.upper() not in ignore_values:
                return cleaned

    return "unknown"


def extract_ip_from_message(message: str) -> str:
    patterns = [
        r"Source Network Address:\s+([^\r\n]+)",
        r"IpAddress:\s+([^\r\n]+)",
        r"Client Address:\s+([^\r\n]+)",
    ]

    for pattern in patterns:
        match = re.search(pattern, message, re.IGNORECASE)
        if match:
            candidate = match.group(1).strip()
            if candidate and candidate not in ["-", "::1", "127.0.0.1"]:
                return candidate

    return "unknown"


def extract_workstation_from_message(message: str) -> str:
    patterns = [
        r"Workstation Name:\s+([^\r\n]+)",
        r"Caller Computer Name:\s+([^\r\n]+)",
        r"Source Workstation:\s+([^\r\n]+)",
    ]

    for pattern in patterns:
        match = re.search(pattern, message, re.IGNORECASE)
        if match:
            candidate = match.group(1).strip()
            if candidate and candidate != "-":
                return candidate

    return "unknown"


def extract_logon_type_from_message(message: str) -> str:
    match = re.search(r"Logon Type:\s+([^\r\n]+)", message, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return "unknown"


def get_events(log_name: str, event_id: int, lookback_hours: int):
    start_time = (datetime.now() - timedelta(hours=lookback_hours)).isoformat()

    ps_command = f"""
    Get-WinEvent -FilterHashtable @{{LogName='{log_name}'; Id={event_id}; StartTime=[datetime]'{start_time}'}} |
    Select-Object TimeCreated, Id, MachineName, ProviderName, Message |
    ConvertTo-Json -Depth 3
    """

    try:
        output = run_powershell(ps_command).strip()

        if not output:
            return []

        data = json.loads(output)

        if isinstance(data, dict):
            data = [data]

        parsed = []

        for item in data:
            message = item.get("Message", "")
            parsed.append({
                "time_created": format_time_created(item.get("TimeCreated", "")),
                "event_id": item.get("Id", ""),
                "computer": item.get("MachineName", ""),
                "provider": item.get("ProviderName", ""),
                "message": message,
                "user": extract_user_from_message(message),
                "source_ip": extract_ip_from_message(message),
                "workstation": extract_workstation_from_message(message),
                "logon_type": extract_logon_type_from_message(message),
            })

        return parsed

    except Exception as e:
        print(f"Error reading {log_name} / {event_id}: {e}")
        return []


def write_csv_report(events, burst_findings):
    os.makedirs("reports", exist_ok=True)
    report_file = get_csv_report_filename()

    with open(report_file, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = [
            "time_created",
            "severity",
            "event_id",
            "computer",
            "user",
            "source_ip",
            "workstation",
            "logon_type",
            "description",
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        for event in events:
            severity, description = classify_event(event["event_id"])
            writer.writerow({
                "time_created": event["time_created"],
                "severity": severity,
                "event_id": event["event_id"],
                "computer": event["computer"],
                "user": event["user"],
                "source_ip": event["source_ip"],
                "workstation": event["workstation"],
                "logon_type": event["logon_type"],
                "description": description,
            })

        for finding in burst_findings:
            writer.writerow({
                "time_created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "severity": finding["severity"],
                "event_id": finding["event_id"],
                "computer": finding["computer"],
                "user": finding["user"],
                "source_ip": "n/a",
                "workstation": "n/a",
                "logon_type": "n/a",
                "description": finding["description"],
            })

    return report_file


def write_json_report(events, burst_findings, summary, anomalies):
    os.makedirs("reports", exist_ok=True)
    report_file = get_json_report_filename()

    json_data = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "events": [],
        "burst_findings": burst_findings,
        "anomalies": anomalies,
    }

    for event in events:
        severity, description = classify_event(event["event_id"])
        json_data["events"].append({
            "time_created": event["time_created"],
            "severity": severity,
            "event_id": event["event_id"],
            "computer": event["computer"],
            "user": event["user"],
            "source_ip": event["source_ip"],
            "workstation": event["workstation"],
            "logon_type": event["logon_type"],
            "provider": event["provider"],
            "description": description,
            "message": event["message"],
        })

    with open(report_file, "w", encoding="utf-8") as jsonfile:
        json.dump(json_data, jsonfile, indent=4)

    return report_file


def print_summary(summary):
    print("\n=== Summary ===")
    print(f"Total matching events: {summary['total_matching_events']}")
    print(f"High severity: {summary['high_severity']}")
    print(f"Medium severity: {summary['medium_severity']}")
    print(f"Low severity: {summary['low_severity']}")
    print(f"Burst detections: {summary['burst_detections']}")


def get_scan_choice():
    print("Choose a scan type:")
    print("1. All events")
    print("2. Failed logons only")
    print("3. PowerShell events only")
    print("4. Account changes only")
    print("")

    choice = input("Enter your choice (1-4): ").strip()

    if choice not in ["1", "2", "3", "4"]:
        print("Invalid choice. Defaulting to All events.\n")
        return "1"

    return choice


def get_event_plan(choice):
    if choice == "2":
        return [
            (SECURITY_LOG, EVENT_IDS["failed_logon"]),
            (SECURITY_LOG, EVENT_IDS["account_lockout"]),
            (SECURITY_LOG, EVENT_IDS["successful_logon"]),
        ]
    elif choice == "3":
        return [
            (POWERSHELL_LOG, EVENT_IDS["powershell_scriptblock"]),
        ]
    elif choice == "4":
        return [
            (SECURITY_LOG, EVENT_IDS["new_account"]),
            (SECURITY_LOG, EVENT_IDS["deleted_account"]),
            (SECURITY_LOG, EVENT_IDS["group_membership_change"]),
        ]

    return [
        (SECURITY_LOG, EVENT_IDS["failed_logon"]),
        (SECURITY_LOG, EVENT_IDS["successful_logon"]),
        (SECURITY_LOG, EVENT_IDS["special_privileges"]),
        (SECURITY_LOG, EVENT_IDS["new_account"]),
        (SECURITY_LOG, EVENT_IDS["deleted_account"]),
        (SECURITY_LOG, EVENT_IDS["account_lockout"]),
        (SECURITY_LOG, EVENT_IDS["group_membership_change"]),
        (SECURITY_LOG, EVENT_IDS["audit_log_cleared"]),
        (POWERSHELL_LOG, EVENT_IDS["powershell_scriptblock"]),
    ]


def print_key_findings(events, burst_findings):
    print("\n=== Key Findings ===")

    if not events and not burst_findings:
        print("- No suspicious activity was identified in the selected scope.")
        return

    powershell_events = [e for e in events if e["event_id"] == 4104]
    failed_logons = [e for e in events if e["event_id"] == 4625]
    lockouts = [e for e in events if e["event_id"] == 4740]
    account_changes = [e for e in events if e["event_id"] in [4720, 4726, 4732]]
    audit_clear_events = [e for e in events if e["event_id"] == 1102]

    if powershell_events:
        print(f"- PowerShell activity detected: {len(powershell_events)} event(s).")
    if failed_logons:
        print(f"- Failed logon activity detected: {len(failed_logons)} event(s).")
    if lockouts:
        print(f"- Account lockouts detected: {len(lockouts)} event(s).")
    if account_changes:
        print(f"- Account change activity detected: {len(account_changes)} event(s).")
    if audit_clear_events:
        print(f"- Audit log clearing detected: {len(audit_clear_events)} event(s).")
    if burst_findings:
        print(f"- Burst detection triggered: {len(burst_findings)} finding(s).")

    if not any([powershell_events, failed_logons, lockouts, account_changes, audit_clear_events, burst_findings]):
        print("- Events were found, but none matched the higher-priority finding categories.")


def main():
    print("\n=== Suspicious Activity Monitor ===\n")

    choice = get_scan_choice()
    event_plan = get_event_plan(choice)

    all_events = []

    for log_name, event_id in event_plan:
        all_events.extend(get_events(log_name, event_id, LOOKBACK_HOURS))

    all_events.sort(key=lambda x: x["time_created"])

    if not all_events:
        print("No matching events found in the selected time range.")

    for event in all_events:
        severity, description = classify_event(event["event_id"])
        risk_note = explain_risk(event["event_id"])
        print(
            f"[{severity}] {event['time_created']} | "
            f"Event {event['event_id']} | {description} | "
            f"User: {event['user']} | IP: {event['source_ip']} | "
            f"Workstation: {event['workstation']} | "
            f"Logon Type: {event['logon_type']} | Host: {event['computer']}"
        )
        print(f"  ↳ Why it matters: {risk_note}")

    burst_findings = detect_failed_logon_burst(all_events)

    for finding in burst_findings:
        print(f"[{finding['severity']}] BURST DETECTION | {finding['description']}")

    anomalies = detect_all_anomalies(all_events)

    print("\n=== Anomalies Detected ===")
    if anomalies:
        for anomaly in anomalies:
            print(f"[{anomaly['severity']}] {anomaly['description']}")
    else:
        print("No anomalies detected.")

    print_key_findings(all_events, burst_findings)

    summary = build_summary(all_events, burst_findings)
    print_summary(summary)

    csv_report = write_csv_report(all_events, burst_findings)
    json_report = write_json_report(all_events, burst_findings, summary, anomalies)

    print(f"\nCSV report saved to: {csv_report}")
    print(f"JSON report saved to: {json_report}")


if __name__ == "__main__":
    main()