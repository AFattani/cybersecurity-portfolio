# audit.py

import csv
import json
import os
from datetime import datetime

from config import *
from checks import check_firewall, check_admin_users, check_services


def write_reports(results, summary):
    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")

    csv_file = f"reports/audit_{timestamp}.csv"
    json_file = f"reports/audit_{timestamp}.json"

    # CSV
    with open(csv_file, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Check", "Severity", "Result"])

        for r in results:
            writer.writerow(r)

    # JSON
    with open(json_file, "w") as f:
        json.dump({
            "generated_at": timestamp,
            "summary": summary,
            "results": results
        }, f, indent=4)

    return csv_file, json_file


def main():
    print("\n=== System Security Audit ===\n")

    results = []

    if CHECK_FIREWALL:
        severity, msg = check_firewall()
        results.append(("Firewall", severity, msg))
        print(f"[{severity}] {msg}")

    if CHECK_ADMIN_USERS:
        severity, msg = check_admin_users()
        results.append(("Admin Users", severity, msg))
        print(f"[{severity}] {msg}")

    if CHECK_RUNNING_SERVICES:
        severity, msg = check_services()
        results.append(("Services", severity, msg))
        print(f"[{severity}] {msg}")

    # Summary
    summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for _, severity, _ in results:
        summary[severity] += 1

    print("\n=== Summary ===")
    for k, v in summary.items():
        print(f"{k}: {v}")

    csv_file, json_file = write_reports(results, summary)

    print(f"\nCSV report saved to: {csv_file}")
    print(f"JSON report saved to: {json_file}")


if __name__ == "__main__":
    main()