"""Run monitoring cycles and security analysis, storing results in SQLite."""
import os
import time

from . import checks, db, security


def run_cycle(config, db_path=None):
    conn = db.connect(db_path)
    now = int(time.time())
    timeout = config.get("timeout_seconds", 3)
    limit = config.get("latency_threshold_ms", 500)

    for t in config["targets"]:
        prev = conn.execute("SELECT up FROM checks WHERE target=? ORDER BY id DESC LIMIT 1",
                            (t["name"],)).fetchone()
        up, latency = checks.tcp_check(t["host"], t["port"], timeout)
        conn.execute("INSERT INTO checks (target,host,port,up,latency_ms,ts) VALUES (?,?,?,?,?,?)",
                     (t["name"], t["host"], t["port"], int(up), latency, now))
        conn.commit()
        label = f"{t['name']} ({t['host']}:{t['port']})"
        if not up and (prev is None or prev["up"]):
            db.add_alert(conn, f"down:{t['name']}:{now}", "high", "availability",
                         f"{label} is unreachable")
        elif up and prev is not None and not prev["up"]:
            db.add_alert(conn, f"recovered:{t['name']}:{now}", "info", "availability",
                         f"{label} is back online")
        elif up and latency > limit:
            db.add_alert(conn, f"latency:{t['name']}:{now // 300}", "medium", "performance",
                         f"{label} slow response: {latency} ms (limit {limit} ms)")

    new_alerts = analyze_logs(config, conn)
    conn.close()
    return {"checked": len(config["targets"]), "new_security_alerts": new_alerts}


def analyze_logs(config, conn):
    path = config.get("auth_log")
    if not path or not os.path.exists(path):
        return 0
    with open(path, errors="ignore") as f:
        events = security.parse_auth_log(f)
    bf = config.get("bruteforce", {})
    found = security.detect_bruteforce(events, bf.get("threshold", 5), bf.get("window_seconds", 300))
    return sum(db.add_alert(conn, a["fingerprint"], a["severity"], a["category"], a["message"])
               for a in found)


def run_audit(config, db_path=None):
    """Scan configured private hosts for open ports; alert on risky services."""
    conn = db.connect(db_path)
    report = {}
    for host in config.get("audit_hosts", []):
        try:
            open_ports = checks.scan_ports(host)
        except PermissionError as e:
            report[host] = {"error": str(e)}
            continue
        report[host] = {"open_ports": [{"port": p, "service": checks.COMMON_PORTS.get(p, "?")}
                                       for p in open_ports]}
        for p in open_ports:
            sev = checks.RISKY_PORTS.get(p)
            if sev:
                db.add_alert(conn, f"port:{host}:{p}", sev, "exposed-service",
                             f"Risky service {checks.COMMON_PORTS[p]} open on {host}:{p}")
    conn.close()
    return report
