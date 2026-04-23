# detections.py

from collections import Counter, defaultdict
from datetime import datetime


def classify_event(event_id: int) -> tuple[str, str]:
    if event_id == 4625:
        return ("MEDIUM", "Failed logon attempt")
    elif event_id == 4624:
        return ("LOW", "Successful logon")
    elif event_id == 4740:
        return ("HIGH", "Account locked out")
    elif event_id == 4720:
        return ("HIGH", "New user account created")
    elif event_id == 4726:
        return ("HIGH", "User account deleted")
    elif event_id == 4732:
        return ("HIGH", "User added to privileged/local group")
    elif event_id == 4672:
        return ("MEDIUM", "Special privileges assigned to new logon")
    elif event_id == 1102:
        return ("HIGH", "Audit log cleared")
    elif event_id == 4104:
        return ("HIGH", "PowerShell script block logged")
    return ("LOW", "Unknown event")


def explain_risk(event_id: int) -> str:
    explanations = {
        4625: "Repeated failed logons may indicate password guessing, user error, or account misuse.",
        4624: "Successful logon recorded. Review if the timing, user, or source is unexpected.",
        4740: "Account lockout detected. This may indicate repeated failed logons or possible brute-force activity.",
        4720: "A new user account was created. Verify whether this was authorised.",
        4726: "A user account was deleted. Confirm this change was expected.",
        4732: "A user was added to a group. Review whether elevated access was granted appropriately.",
        4672: "Special privileges were assigned at logon. Check whether this admin-level access is normal.",
        1102: "The audit log was cleared. This can be suspicious and may indicate an attempt to remove evidence.",
        4104: "PowerShell script execution was logged. Review the script content for administrative or malicious activity.",
    }
    return explanations.get(event_id, "Review this event for context and legitimacy.")


def detect_failed_logon_burst(events, threshold=5):
    counter = Counter()

    for event in events:
        if event["event_id"] == 4625:
            key = (event.get("computer", "unknown"), event.get("user", "unknown"))
            counter[key] += 1

    findings = []

    for (computer, user), count in counter.items():
        if count >= threshold:
            findings.append({
                "severity": "HIGH",
                "event_id": 4625,
                "computer": computer,
                "user": user,
                "description": f"{count} failed logons detected for user '{user}' on '{computer}'"
            })

    return findings


def build_summary(events, burst_findings):
    summary = {
        "total_matching_events": len(events),
        "high_severity": 0,
        "medium_severity": 0,
        "low_severity": 0,
        "burst_detections": len(burst_findings),
    }

    for event in events:
        severity, _ = classify_event(event["event_id"])
        if severity == "HIGH":
            summary["high_severity"] += 1
        elif severity == "MEDIUM":
            summary["medium_severity"] += 1
        else:
            summary["low_severity"] += 1

    return summary


def detect_failed_logon_burst_by_ip(events, threshold=5):
    counts = defaultdict(int)
    findings = []

    for event in events:
        if event["event_id"] == 4625:
            ip = event.get("source_ip", "unknown")
            if ip != "unknown":
                counts[ip] += 1

    for ip, count in counts.items():
        if count >= threshold:
            findings.append({
                "type": "failed_logon_burst_by_ip",
                "severity": "HIGH",
                "description": f"{count} failed logons detected from source IP {ip}",
                "source_ip": ip,
            })

    return findings


def detect_success_after_failures(events, threshold=3):
    failures_by_user = defaultdict(int)
    findings = []

    sorted_events = sorted(events, key=lambda e: e.get("time_created", ""))

    for event in sorted_events:
        user = event.get("user", "unknown")

        if event["event_id"] == 4625 and user != "unknown":
            failures_by_user[user] += 1

        elif event["event_id"] == 4624 and user != "unknown":
            if failures_by_user[user] >= threshold:
                findings.append({
                    "type": "success_after_failures",
                    "severity": "HIGH",
                    "description": f"Successful logon for user '{user}' after {failures_by_user[user]} failed attempts",
                    "user": user,
                })
            failures_by_user[user] = 0

    return findings


def detect_after_hours_logons(events, start_hour=19, end_hour=6):
    findings = []

    for event in events:
        if event["event_id"] != 4624:
            continue

        try:
            dt = datetime.strptime(event["time_created"], "%Y-%m-%d %H:%M:%S")
            hour = dt.hour
            after_hours = hour >= start_hour or hour < end_hour

            if after_hours:
                findings.append({
                    "type": "after_hours_logon",
                    "severity": "MEDIUM",
                    "description": f"After-hours successful logon detected for user '{event.get('user', 'unknown')}' at {event['time_created']}",
                    "user": event.get("user", "unknown"),
                    "source_ip": event.get("source_ip", "unknown"),
                })
        except Exception:
            continue

    return findings


def detect_suspicious_external_ips(events):
    findings = []

    for event in events:
        if event["event_id"] not in [4624, 4625, 4740]:
            continue

        ip = event.get("source_ip", "unknown")
        if ip == "unknown":
            continue

        is_private = (
            ip.startswith("10.")
            or ip.startswith("192.168.")
            or ip.startswith("172.16.")
            or ip.startswith("172.17.")
            or ip.startswith("172.18.")
            or ip.startswith("172.19.")
            or ip.startswith("172.20.")
            or ip.startswith("172.21.")
            or ip.startswith("172.22.")
            or ip.startswith("172.23.")
            or ip.startswith("172.24.")
            or ip.startswith("172.25.")
            or ip.startswith("172.26.")
            or ip.startswith("172.27.")
            or ip.startswith("172.28.")
            or ip.startswith("172.29.")
            or ip.startswith("172.30.")
            or ip.startswith("172.31.")
        )

        if not is_private:
            findings.append({
                "type": "external_ip_activity",
                "severity": "MEDIUM",
                "description": f"Authentication-related activity observed from external/public IP {ip}",
                "source_ip": ip,
                "user": event.get("user", "unknown"),
            })

    return findings


def detect_all_anomalies(events):
    findings = []
    findings.extend(detect_failed_logon_burst_by_ip(events))
    findings.extend(detect_success_after_failures(events))
    findings.extend(detect_after_hours_logons(events))
    findings.extend(detect_suspicious_external_ips(events))
    return findings