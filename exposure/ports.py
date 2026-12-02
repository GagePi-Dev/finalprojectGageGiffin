# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Names the service that usually uses a port. This is a hint, not proof."""

SERVICES = {
    # Web, including the alternate ports that Cloudflare uses
    80: "HTTP",
    443: "HTTPS",
    2052: "HTTP (alternate)",
    2053: "HTTPS (alternate)",
    2082: "HTTP (alternate)",
    2083: "HTTPS (alternate)",
    2086: "HTTP (alternate)",
    2087: "HTTPS (alternate)",
    2095: "HTTP (alternate)",
    2096: "HTTPS (alternate)",
    8080: "HTTP (alternate)",
    8443: "HTTPS (alternate)",
    8880: "HTTP (alternate)",
    # Mail
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    465: "SMTPS",
    587: "SMTP submission",
    993: "IMAPS",
    995: "POP3S",
    # Remote access and VPN
    22: "SSH",
    23: "Telnet",
    1194: "OpenVPN",
    1723: "PPTP",
    3389: "RDP",
    5900: "VNC",
    5985: "WinRM",
    51820: "WireGuard",
    # File sharing
    21: "FTP",
    139: "NetBIOS",
    445: "SMB",
    873: "rsync",
    2049: "NFS",
    # Network services
    53: "DNS",
    123: "NTP",
    161: "SNMP",
    389: "LDAP",
    # Databases
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
    # Homelab apps
    2375: "Docker API",
    8006: "Proxmox",
    8123: "Home Assistant",
    25565: "Minecraft",
    32400: "Plex",
}

# Services that usually shouldn't be open to the whole internet
RISKY_PORTS = {
    23, 3389, 5900, 5985,  # remote access
    139, 445, 873, 2049,  # file sharing
    161, 389,  # network services
    1433, 1521, 3306, 5432, 6379, 9200, 27017,  # databases
    2375, 8006,  # admin
}


def service_name(value):
    """Return the service that usually uses a port, or "" if unknown."""
    if not value.isdecimal():
        return ""
    return SERVICES.get(int(value), "")


def is_risky(value):
    """Return True if a port usually shouldn't be open to the internet."""
    return value.isdecimal() and int(value) in RISKY_PORTS
