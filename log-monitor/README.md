# Suspicious Activity Monitor

A Python-based Windows log analysis and anomaly detection tool designed to simulate basic SOC (Security Operations Centre) workflows.

## Overview

This tool collects Windows Event Logs using PowerShell, analyses them for suspicious activity, and generates structured reports.

It is designed as a beginner-to-intermediate cybersecurity project demonstrating:

- Log analysis
- Event classification
- Basic anomaly detection
- Security-focused thinking

---

## Features

- Collects Windows Event Logs using PowerShell
- Supports multiple scan types:
  - All events
  - Failed logons
  - PowerShell activity
  - Account changes
- Extracts:
  - User
  - Source IP
  - Workstation
  - Logon type
- Classifies events by severity
- Provides analyst-style explanations ("Why it matters")
- Detects anomalies:
  - Failed logon bursts
  - Failed logons by IP
  - Successful login after failures
  - After-hours logins
  - External/public IP activity
- Generates reports:
  - CSV (for quick review)
  - JSON (for structured analysis)

---

## Example Output


---

## Event IDs Covered

- 4625 – Failed logon
- 4624 – Successful logon
- 4672 – Special privileges assigned
- 4720 – Account created
- 4726 – Account deleted
- 4732 – Group membership change
- 4740 – Account lockout
- 1102 – Audit log cleared
- 4104 – PowerShell script block

---

## How to Run

```powershell
python monitor.py