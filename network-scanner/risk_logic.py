# risk_logic.py

SERVICE_MAP = {
    21: ("FTP", "HIGH", "Insecure file transfer protocol; credentials may be exposed in plaintext."),
    22: ("SSH", "LOW", "Secure remote access service; normal but should still be monitored."),
    23: ("Telnet", "HIGH", "Insecure remote access protocol; transmits credentials in plaintext."),
    25: ("SMTP", "MEDIUM", "Mail service; can be abused for spam, relay misuse, or phishing operations."),
    53: ("DNS", "LOW", "DNS service; normal in infrastructure but should be expected on the host."),
    80: ("HTTP", "LOW", "Web service over plaintext; may be normal but content is unencrypted."),
    110: ("POP3", "MEDIUM", "Legacy mail retrieval service; may expose credentials if not secured."),
    135: ("RPC", "MEDIUM", "Windows RPC service; useful for administration but can aid enumeration."),
    139: ("NetBIOS", "MEDIUM", "Legacy Windows file-sharing related service; can aid host discovery and enumeration."),
    143: ("IMAP", "MEDIUM", "Mail access service; should be secured if exposed."),
    443: ("HTTPS", "LOW", "Secure web service; normal for web applications."),
    445: ("SMB", "HIGH", "Windows file sharing service; commonly abused for lateral movement and enumeration."),
    3389: ("RDP", "HIGH", "Remote Desktop service; high-value target for brute-force and unauthorised access."),
    3306: ("MySQL", "HIGH", "Database service; sensitive if exposed beyond trusted networks."),
    5432: ("PostgreSQL", "HIGH", "Database service; sensitive if exposed beyond trusted networks."),
    5900: ("VNC", "HIGH", "Remote desktop service; may be weakly secured or exposed."),
    8080: ("HTTP-alt", "MEDIUM", "Alternate web port; common for admin panels and test services."),
}


def get_service_info(port: int):
    return SERVICE_MAP.get(port, ("Unknown", "LOW", "Unknown service; review manually."))


def profile_host(open_ports):
    port_set = set(open_ports)

    if {22, 80}.issubset(port_set) or {22, 443}.issubset(port_set):
        return "Likely Linux/Web server"

    if {135, 139, 445}.intersection(port_set):
        return "Likely Windows host"

    if {3306, 5432}.intersection(port_set):
        return "Likely database host"

    if {3389}.intersection(port_set):
        return "Remote access enabled host"

    if {80, 443, 8080}.intersection(port_set):
        return "Likely web-enabled host"

    if len(open_ports) == 0:
        return "No visible services"

    return "General-purpose host"


def calculate_host_risk(open_ports):
    if not open_ports:
        return "LOW"

    high_risk_ports = {21, 23, 445, 3389, 3306, 5432, 5900}
    medium_risk_ports = {25, 110, 135, 139, 143, 8080}

    high_count = len([p for p in open_ports if p in high_risk_ports])
    medium_count = len([p for p in open_ports if p in medium_risk_ports])

    if high_count >= 2 or len(open_ports) >= 6:
        return "HIGH"
    if high_count >= 1 or medium_count >= 2:
        return "MEDIUM"
    return "LOW"


def flag_suspicious_host(ip, open_ports):
    reasons = []

    if len(open_ports) >= 6:
        reasons.append("Host has many open ports")

    if 23 in open_ports:
        reasons.append("Telnet exposed")

    if 445 in open_ports:
        reasons.append("SMB exposed")

    if 3389 in open_ports:
        reasons.append("RDP exposed")

    if 21 in open_ports:
        reasons.append("FTP exposed")

    if 3306 in open_ports or 5432 in open_ports:
        reasons.append("Database service exposed")

    if reasons:
        return {
            "ip": ip,
            "reasons": reasons
        }

    return None