# checks.py

import subprocess


def run_powershell(command):
    result = subprocess.run(
        ["powershell", "-Command", command],
        capture_output=True,
        text=True
    )
    return result.stdout.strip()


# 🔹 Firewall Check
def check_firewall():
    output = run_powershell("Get-NetFirewallProfile | Select-Object Name, Enabled")

    if "False" in output:
        return ("HIGH", "Firewall is DISABLED")
    return ("LOW", "Firewall is enabled")


# 🔹 Admin Users Check
def check_admin_users():
    output = run_powershell("net localgroup administrators")

    users = []
    capture = False

    for line in output.splitlines():
        if "----" in line:
            capture = True
            continue
        if capture:
            if line.strip():
                users.append(line.strip())

    count = len(users)

    if count > 2:
        return ("MEDIUM", f"{count} administrator accounts found")
    return ("LOW", f"{count} administrator accounts found")


# 🔹 Running Services Check
def check_services():
    output = run_powershell("Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name")

    services = output.splitlines()

    if len(services) > 100:
        return ("MEDIUM", "Large number of running services detected")

    return ("LOW", "Normal number of running services")