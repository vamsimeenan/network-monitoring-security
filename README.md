# Network Monitoring and Security Platform

A Python/Flask platform that monitors the availability of network services in real time and detects common security threats. It combines **uptime monitoring**, **exposed-service auditing** and **brute-force attack detection** in a live dashboard.

## Screenshot
![Dashboard](docs/dashboard.png)

## Features
- **Service monitoring**: TCP health checks with latency and uptime % for every target, checked in a background thread
- **Smart alerting**: alerts on outage, recovery and high latency; duplicate alerts are suppressed
- **Brute-force detection**: parses SSH auth logs and uses a sliding-window algorithm to flag IPs with repeated failed logins
- **Compromise detection**: raises a *critical* alert when a flagged IP later logs in successfully
- **Port audit**: scans your own machines for risky open services (Telnet, RDP, SMB, VNC, databases)
- **Safety guard**: the scanner only accepts loopback/private addresses, so it cannot be pointed at public hosts
- **Live dashboard** with status cards, latency sparklines and a colour-coded alert table
- **CLI tools** and **8 automated pytest tests**

## Tech Stack
Python, Flask, SQLite, sockets, threading, regex, JavaScript, pytest

## Project Structure
```
├── app.py                 # Flask dashboard + REST API + background monitor
├── netmon/
│   ├── checks.py          # TCP checks, port audit, private-address guard
│   ├── security.py        # log parsing + brute-force detection
│   ├── engine.py          # monitoring cycle, alert logic
│   ├── db.py              # SQLite storage
│   └── cli.py             # command line tools
├── templates/ static/     # dashboard UI
├── sample_data/auth.log   # sample SSH log containing an attack
├── config.json            # targets and thresholds
└── tests/
```

## How to Run
```bash
git clone https://github.com/vamsimeenan/network-monitoring-security.git
cd network-monitoring-security
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 and click **Run checks now**. The sample log produces a brute-force alert and a possible-compromise alert.

### CLI
```bash
python -m netmon.cli scan 127.0.0.1                 # audit open ports (private hosts only)
python -m netmon.cli analyze sample_data/auth.log   # detect brute-force attacks
```

### Tests
```bash
python -m pytest
```

## Configuration
Edit `config.json` to change monitored targets, check interval, latency limit, brute-force threshold/window, and the log file to analyse. Point `auth_log` at `/var/log/auth.log` on a Linux server to analyse real logs.

## REST API
| Endpoint | Method | Description |
|---|---|---|
| `/api/status` | GET | Latest status, latency and uptime per target |
| `/api/alerts` | GET | 50 most recent alerts |
| `/api/run` | POST | Run a monitoring cycle now |
| `/api/audit` | POST | Run the port audit on configured private hosts |

## Ethical Use
This is a defensive tool. Only monitor and audit systems you own or have written permission to test.

## Future Improvements
- Email / Telegram alert notifications
- GeoIP lookup for attacking IPs and automatic IP blocking
- Docker deployment and PostgreSQL support

## Author
**vamsimeenan**  
NIT Andhra Pradesh  
Email: vamsimeenanravuri@gmail.com  
GitHub: https://github.com/vamsimeenan
