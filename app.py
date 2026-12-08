"""Flask dashboard for network monitoring and security alerts."""
import json
import os
import threading
import time

from flask import Flask, jsonify, render_template

from netmon import db, engine

app = Flask(__name__)


def load_config():
    with open(os.environ.get("NETMON_CONFIG", "config.json")) as f:
        return json.load(f)


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/status")
def api_status():
    conn = db.connect()
    out = []
    for t in load_config()["targets"]:
        rows = conn.execute("SELECT up, latency_ms, ts FROM checks WHERE target=? "
                            "ORDER BY id DESC LIMIT 100", (t["name"],)).fetchall()
        last = rows[0] if rows else None
        out.append({
            "name": t["name"], "host": t["host"], "port": t["port"],
            "up": bool(last["up"]) if last else None,
            "latency_ms": last["latency_ms"] if last else None,
            "uptime_pct": round(100 * sum(r["up"] for r in rows) / len(rows), 1) if rows else None,
            "history": [r["latency_ms"] for r in reversed(rows[:30])]})
    conn.close()
    return jsonify(out)


@app.route("/api/alerts")
def api_alerts():
    conn = db.connect()
    rows = conn.execute("SELECT severity, category, message, ts FROM alerts "
                        "ORDER BY ts DESC, id DESC LIMIT 50").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/run", methods=["POST"])
def api_run():
    return jsonify(engine.run_cycle(load_config()))


@app.route("/api/audit", methods=["POST"])
def api_audit():
    return jsonify(engine.run_audit(load_config()))


def background_loop():
    while True:
        try:
            cfg = load_config()
            engine.run_cycle(cfg)
            time.sleep(cfg.get("interval_seconds", 30))
        except Exception as exc:  # keep the monitor alive
            print("monitor error:", exc)
            time.sleep(30)


if __name__ == "__main__":
    threading.Thread(target=background_loop, daemon=True).start()
    app.run(debug=False, port=5000)
