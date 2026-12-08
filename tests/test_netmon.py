import json
import os
import socket
import tempfile
import threading

import pytest

from netmon import checks, security

AUTH_LOG = os.path.join(os.path.dirname(__file__), "..", "sample_data", "auth.log")


@pytest.fixture
def local_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def accept():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                srv.accept()[0].close()
            except OSError:
                pass

    threading.Thread(target=accept, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()


def test_tcp_check_up(local_server):
    up, latency = checks.tcp_check("127.0.0.1", local_server)
    assert up and latency is not None


def test_tcp_check_down():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    assert checks.tcp_check("127.0.0.1", port, timeout=0.5) == (False, None)


def test_scan_finds_open_port(local_server):
    assert local_server in checks.scan_ports("127.0.0.1", [local_server, 1])


def test_scan_refuses_public_ip():
    with pytest.raises(PermissionError):
        checks.scan_ports("8.8.8.8")


def test_parse_and_detect_bruteforce():
    with open(AUTH_LOG) as f:
        events = security.parse_auth_log(f)
    alerts = security.detect_bruteforce(events, threshold=5, window_seconds=300)
    cats = {a["category"] for a in alerts}
    assert cats == {"brute-force", "possible-compromise"}
    assert all("203.0.113.50" in a["message"] for a in alerts)


def test_no_false_positive_for_normal_user():
    lines = ["Dec  7 10:00:01 s sshd[1]: Failed password for bob from 10.0.0.5 port 1 ssh2",
             "Dec  7 10:00:30 s sshd[2]: Accepted password for bob from 10.0.0.5 port 1 ssh2"]
    assert security.detect_bruteforce(security.parse_auth_log(lines)) == []


def test_slow_failures_outside_window_not_flagged():
    lines = [f"Dec  7 1{i}:00:00 s sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"
             for i in range(6)]  # one per hour
    assert security.detect_bruteforce(security.parse_auth_log(lines), 5, 300) == []


def test_dashboard_api(local_server, monkeypatch):
    tmp = tempfile.mkdtemp()
    cfg = {"timeout_seconds": 1, "latency_threshold_ms": 500, "auth_log": AUTH_LOG,
           "bruteforce": {"threshold": 5, "window_seconds": 300}, "audit_hosts": ["127.0.0.1"],
           "targets": [{"name": "Local", "host": "127.0.0.1", "port": local_server}]}
    cfg_path = os.path.join(tmp, "c.json")
    json.dump(cfg, open(cfg_path, "w"))
    monkeypatch.setenv("NETMON_CONFIG", cfg_path)
    monkeypatch.setenv("NETMON_DB", os.path.join(tmp, "t.db"))
    import app as appmod
    client = appmod.app.test_client()
    assert client.get("/").status_code == 200
    assert client.post("/api/run").json["new_security_alerts"] == 2
    assert client.post("/api/run").json["new_security_alerts"] == 0  # deduplicated
    status = client.get("/api/status").json
    assert status[0]["up"] is True and status[0]["uptime_pct"] == 100.0
    assert len(client.get("/api/alerts").json) == 2
    assert "127.0.0.1" in client.post("/api/audit").json
