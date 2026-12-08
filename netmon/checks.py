"""Availability checks and a restricted port audit."""
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
                110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
                445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                5900: "VNC", 8080: "HTTP-Alt"}
# Services that should rarely be exposed: port -> severity
RISKY_PORTS = {23: "high", 445: "high", 3389: "high", 5900: "high",
               21: "medium", 135: "medium", 139: "medium", 3306: "medium", 5432: "medium"}


def tcp_check(host, port, timeout=3.0):
    """Return (is_up, latency_ms) for a single TCP connection attempt."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.perf_counter() - start) * 1000, 1)
    except OSError:
        return False, None


def is_authorized_target(host):
    """Port audits are limited to loopback/private addresses (your own network)."""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (OSError, ValueError):
        return False
    return ip.is_loopback or ip.is_private


def scan_ports(host, ports=None, timeout=0.5):
    """Return a sorted list of open ports. Refuses non-private targets."""
    if not is_authorized_target(host):
        raise PermissionError(f"{host} is not a loopback/private address; audit refused.")
    ports = list(ports or COMMON_PORTS)
    with ThreadPoolExecutor(max_workers=32) as pool:
        results = pool.map(lambda p: (p, tcp_check(host, p, timeout)[0]), ports)
    return sorted(p for p, is_open in results if is_open)
