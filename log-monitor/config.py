# config.py

from datetime import datetime

SECURITY_LOG = "Security"
POWERSHELL_LOG = "Microsoft-Windows-PowerShell/Operational"

EVENT_IDS = {
    "failed_logon": 4625,
    "successful_logon": 4624,
    "special_privileges": 4672,
    "new_account": 4720,
    "deleted_account": 4726,
    "account_lockout": 4740,
    "group_membership_change": 4732,
    "audit_log_cleared": 1102,
    "powershell_scriptblock": 4104,
}

LOOKBACK_HOURS = 120


def get_timestamp():
    return datetime.now().strftime("%Y-%m-%d_%H-%M")


def get_csv_report_filename():
    timestamp = get_timestamp()
    return f"reports/alerts_{timestamp}.csv"


def get_json_report_filename():
    timestamp = get_timestamp()
    return f"reports/alerts_{timestamp}.json"