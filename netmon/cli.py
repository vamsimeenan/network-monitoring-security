"""Command line tools:  python -m netmon.cli scan 127.0.0.1 | analyze sample_data/auth.log"""
import sys

from . import checks, security


def main(argv):
    if len(argv) == 3 and argv[1] == "scan":
        try:
            ports = checks.scan_ports(argv[2])
        except PermissionError as e:
            print(e); return 1
        for p in ports:
            flag = f"  <-- RISKY ({checks.RISKY_PORTS[p]})" if p in checks.RISKY_PORTS else ""
            print(f"{p:5d}/tcp open  {checks.COMMON_PORTS.get(p, '?')}{flag}")
        print(f"{len(ports)} open port(s) found.")
        return 0
    if len(argv) == 3 and argv[1] == "analyze":
        with open(argv[2], errors="ignore") as f:
            alerts = security.detect_bruteforce(security.parse_auth_log(f))
        for a in alerts:
            print(f"[{a['severity'].upper()}] {a['message']}")
        print(f"{len(alerts)} alert(s).")
        return 0
    print("Usage: python -m netmon.cli scan <private-host> | analyze <auth.log>")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
