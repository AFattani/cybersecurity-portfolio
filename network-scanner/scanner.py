# scanner.py

import socket
import ipaddress
import csv
import json
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from config import SCAN_MODE, NETWORK_RANGE, TARGET_HOSTS, COMMON_PORTS, TIMEOUT, MAX_THREADS
from risk_logic import get_service_info, profile_host, calculate_host_risk, flag_suspicious_host


def is_host_up(ip):
    """
    Checks whether a host is reachable by attempting common ports.
    This is a simple lab-friendly approach.
    """
    probe_ports = [80, 443, 22, 445, 3389]

    for port in probe_ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(TIMEOUT)
                if sock.connect_ex((str(ip), port)) == 0:
                    return True
        except Exception:
            continue

    return False


def scan_port(ip, port):
    """
    Attempts to connect to a single TCP port.
    Returns the port if open, otherwise None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((str(ip), port))
            if result == 0:
                return port
    except Exception:
        return None

    return None


def scan_host(ip):
    """
    Scan a single host for common ports and enrich with profile/risk data.
    """
    open_ports = []

    for port in COMMON_PORTS:
        result = scan_port(ip, port)
        if result is not None:
            open_ports.append(result)

    host_profile = profile_host(open_ports)
    host_risk = calculate_host_risk(open_ports)
    suspicious = flag_suspicious_host(str(ip), open_ports)

    services = []
    for port in open_ports:
        service_name, risk_level, explanation = get_service_info(port)
        services.append({
            "port": port,
            "service": service_name,
            "risk_level": risk_level,
            "explanation": explanation
        })

    return {
        "ip": str(ip),
        "open_ports": open_ports,
        "profile": host_profile,
        "risk_level": host_risk,
        "services": services,
        "suspicious": suspicious
    }


def write_csv_report(results):
    os.makedirs("reports", exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
    filename = f"reports/network_scan_{timestamp}.csv"

    with open(filename, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = ["ip", "port", "service", "service_risk", "host_profile", "host_risk", "explanation"]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        for host in results:
            if not host["services"]:
                writer.writerow({
                    "ip": host["ip"],
                    "port": "",
                    "service": "No open common ports found",
                    "service_risk": "",
                    "host_profile": host["profile"],
                    "host_risk": host["risk_level"],
                    "explanation": ""
                })
            else:
                for service in host["services"]:
                    writer.writerow({
                        "ip": host["ip"],
                        "port": service["port"],
                        "service": service["service"],
                        "service_risk": service["risk_level"],
                        "host_profile": host["profile"],
                        "host_risk": host["risk_level"],
                        "explanation": service["explanation"]
                    })

    return filename


def write_json_report(results, summary, suspicious_hosts):
    os.makedirs("reports", exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
    filename = f"reports/network_scan_{timestamp}.json"

    payload = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "network_range": NETWORK_RANGE,
        "summary": summary,
        "hosts": results,
        "suspicious_hosts": suspicious_hosts
    }

    with open(filename, "w", encoding="utf-8") as jsonfile:
        json.dump(payload, jsonfile, indent=4)

    return filename


def print_summary(results, suspicious_hosts):
    total_hosts = len(results)
    total_open_ports = sum(len(host["open_ports"]) for host in results)

    high_risk_services = 0
    for host in results:
        for service in host["services"]:
            if service["risk_level"] == "HIGH":
                high_risk_services += 1

    print("\n=== Network Summary ===")
    print(f"Hosts discovered: {total_hosts}")
    print(f"Total open ports: {total_open_ports}")
    print(f"High-risk services detected: {high_risk_services}")
    print(f"Suspicious hosts: {len(suspicious_hosts)}")

    return {
        "hosts_discovered": total_hosts,
        "total_open_ports": total_open_ports,
        "high_risk_services": high_risk_services,
        "suspicious_hosts": len(suspicious_hosts)
    }


def main():
    print("\n=== Network Visibility Scanner ===\n")

    if SCAN_MODE == "list":
        targets = TARGET_HOSTS
        print(f"Scanning target list: {', '.join(targets)}\n")
    else:
        network = ipaddress.ip_network(NETWORK_RANGE, strict=False)
        targets = [str(ip) for ip in network.hosts()]
        print(f"Scanning range: {NETWORK_RANGE}\n")

    live_hosts = []

    print("Discovering live hosts...")

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_ip = {executor.submit(is_host_up, ip): ip for ip in targets}

        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    live_hosts.append(str(ip))
                    print(f"[+] Host up: {ip}")
            except Exception:
                continue

    if not live_hosts:
        print("No live hosts detected in the specified scope.")
        return

    print(f"\nLive hosts found: {len(live_hosts)}\n")

    results = []

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_ip = {executor.submit(scan_host, ip): ip for ip in live_hosts}

        for future in as_completed(future_to_ip):
            host_result = future.result()
            results.append(host_result)

    results.sort(key=lambda x: x["ip"])

    suspicious_hosts = []

    for host in results:
        print(f"Host: {host['ip']}")
        print(f"Open Ports: {', '.join(map(str, host['open_ports'])) if host['open_ports'] else 'None'}")
        print(f"Profile: {host['profile']}")
        print(f"Risk Level: {host['risk_level']}")

        for service in host["services"]:
            print(
                f"  [{service['risk_level']}] Port {service['port']} "
                f"({service['service']}) – {service['explanation']}"
            )

        if host["suspicious"]:
            suspicious_hosts.append(host["suspicious"])
            print("  ⚠ Suspicious Host Detected:")
            for reason in host["suspicious"]["reasons"]:
                print(f"    - {reason}")

        print("")

    summary = print_summary(results, suspicious_hosts)

    csv_file = write_csv_report(results)
    json_file = write_json_report(results, summary, suspicious_hosts)

    print(f"\nCSV report saved to: {csv_file}")
    print(f"JSON report saved to: {json_file}")


if __name__ == "__main__":
    main()