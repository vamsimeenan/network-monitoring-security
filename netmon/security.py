"""Detect brute-force attacks from SSH auth logs."""
import re
from collections import defaultdict
from datetime import datetime

LINE_RE = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+\S+\s+sshd\[\d+\]:\s+"
    r"(Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+)")


def parse_auth_log(lines, year=None):
    """Turn raw sshd log lines into event dicts."""
    year = year or datetime.now().year
    events = []
    for line in lines:
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        mon, day, clock, result, user, ip = m.groups()
        ts = datetime.strptime(f"{year} {mon} {day} {clock}", "%Y %b %d %H:%M:%S")
        events.append({"ts": int(ts.timestamp()), "ok": result == "Accepted",
                       "user": user, "ip": ip})
    return sorted(events, key=lambda e: e["ts"])


def detect_bruteforce(events, threshold=5, window_seconds=300):
    """Flag IPs with >= threshold failed logins inside a sliding window.
    A successful login from a flagged IP afterwards is raised as critical."""
    failed = defaultdict(list)
    for e in events:
        if not e["ok"]:
            failed[e["ip"]].append(e)

    alerts, flagged = [], {}
    for ip, evs in failed.items():
        left = 0
        for right in range(len(evs)):
            while evs[right]["ts"] - evs[left]["ts"] > window_seconds:
                left += 1
            if right - left + 1 >= threshold:
                users = sorted({e["user"] for e in evs})
                flagged[ip] = evs[left]["ts"]
                alerts.append({
                    "fingerprint": f"bruteforce:{ip}:{evs[left]['ts']}",
                    "severity": "high", "category": "brute-force",
                    "message": f"{len(evs)} failed SSH logins from {ip} "
                               f"targeting {len(users)} account(s): {', '.join(users[:5])}"})
                break

    for e in events:
        if e["ok"] and e["ip"] in flagged and e["ts"] >= flagged[e["ip"]]:
            alerts.append({
                "fingerprint": f"compromise:{e['ip']}:{e['user']}:{e['ts']}",
                "severity": "critical", "category": "possible-compromise",
                "message": f"Successful login for '{e['user']}' from {e['ip']} "
                           f"after brute-force activity. Investigate immediately."})
    return alerts
