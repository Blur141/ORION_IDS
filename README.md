# ORION: Operational Reconnaissance & Intelligent Observation Network

A network intrusion detection system with a live web dashboard. ORION reads network packets, works out which service each one belongs to, and raises an alert when traffic looks like an attack.

A small switch in the header changes the source:

- **Simulation** (flask icon): a made-up office network with regular attacks. It needs no special permissions.
- **Live capture** (signal icon): the real packets on your own network card. It needs administrator rights.

![Overview](docs/overview.png)

The overview is a live map. Your devices are in the middle, the internet is around them, and packets travel along the lines. Whatever causes an alert turns into a red or amber diamond. Hover over a point to see only its connections, or click it to list its packets. In simulation, **Test an attack** starts any of ten attacks so you can watch them being caught.

## Start

You need [Python 3.11 or newer](https://www.python.org/downloads/). Node.js is not needed to run ORION.

```bash
git clone https://github.com/Blur141/ORION_IDS.git
cd ORION_IDS
python run.py
```

The first run installs what it needs into `backend/.venv`, then opens <http://localhost:8000>. On macOS and Linux the command may be `python3`.

### Live capture

| System | What to do |
|---|---|
| Windows | Install [Npcap](https://npcap.com) once. Open PowerShell with **Run as administrator**, then `python run.py` |
| macOS, Linux | `sudo python3 run.py`, then open <http://localhost:8000> yourself |

Then press the switch. If Npcap was just installed, restart ORION first. If live capture can't start, the dashboard says why and simulation keeps running. ORION never shows simulated packets while the switch says live.

Only capture on networks you own or have permission to monitor.

### Options

| Option | Meaning |
|---|---|
| `--mode live` | Start in live mode |
| `--interface NAME` | Network card to read (you can also pick it in the dashboard) |
| `--port 8001` | Use another port |
| `--no-browser` | Don't open the dashboard |
| `--db FILE` | Where to keep history (default: `orion.db`) |
| `--host 0.0.0.0 --allow-host 192.168.1.5` | Let other computers open the dashboard at that address. ORION has no login, so be careful |

### If something looks wrong

- **The dashboard looks like an older version:** an older ORION is probably still running. Close its terminal window, then start this one. The version number is next to the ORION name.
- **Live capture does not start:** run `python run.py --check` (with `sudo` on macOS and Linux). It lists the driver, your rights and the network cards, reads packets for 5 seconds, and says what is missing.
- **"ORION can't find it on this computer" (Npcap):** install [Npcap](https://npcap.com/#download) with its default settings and restart ORION.

## What it detects

| Alert | Raised when | Severity |
|---|---|---|
| SYN Flood | 100 or more connection requests per second to one port | Malicious |
| ICMP Flood | 50 or more pings per second from one sender to one target | Malicious |
| Port Scan | 20 ports tried on one device within 30 seconds; malicious from 40 | Suspicious, malicious |
| Stealth Scan | 5 ports probed with NULL, FIN or Xmas packets | Malicious |
| Host Sweep | One port tried on 25 local devices within 10 seconds | Suspicious |
| Brute Force | 15 connections to a login service within 30 seconds | Malicious |
| ARP Spoofing | A second device claims an address that is in use | Malicious |
| DNS Tunneling | 15 long, unique names under one domain within 30 seconds; malicious from 40 | Suspicious, malicious |
| DNS Anomaly | 3 random-looking domains within a minute | Suspicious |
| Credential Leak | A password or API key sent without encryption | Malicious |
| Exposed Service | A connection from the internet to a login, database or file-sharing port | Suspicious |
| Backdoor Port | A connection to a port that malware often uses | Suspicious |
| Risky Domain, Low TTL | Weak signals worth a look | Suspicious |

The limits are in `Thresholds` in [detector.py](backend/orion/detector.py). A whole attack is one alert with a packet count. After 60 quiet seconds, the same attack counts as a new alert.

### Limits to know about

- These are fixed rules. An attacker who goes slowly enough stays below them, and unusual but harmless software can set them off.
- On a switched network or Wi-Fi you mostly see your own computer's traffic and broadcasts, not everyone's.
- Encrypted traffic is not decrypted. Site names come from DNS answers and TLS handshakes, so encrypted DNS, QUIC and Encrypted Client Hello can hide them.
- Every packet that is read gets checked and counted. When traffic is heavy, the list and the saved history hold a sample (up to about 500 packets per second, flagged packets first).
- ORION raises alerts. It does not block anything.

## How it works

```
 Simulator ----+
 (raw frames)  |
               +--> parser --> detectors --> dashboard (WebSocket)
 Network card -+                       \--> history (SQLite)
 (raw frames)
```

The simulator creates real Ethernet frames, and never marks its own attacks. Both sources use the same parser and the same detectors.

```
run.py                   starts everything
backend/orion/
  capture.py             live source (Scapy sockets)
  simulator.py           simulated source and its attacks
  frames.py              builds raw frames for the simulator and tests
  packets.py             frame to dictionary: Ethernet, ARP, IP, TCP, UDP, DNS, TLS, HTTP
  services.py            known services and categories
  detector.py            detection rules
  engine.py              runs the pipeline and switches modes
  storage.py             SQLite
  api.py                 REST, WebSocket, and the dashboard files
  web/                   built dashboard
backend/tests/           tests
frontend/                dashboard source (React, Vite)
```

## API

Interactive documentation is at <http://localhost:8000/docs>.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | Mode, state and counters |
| POST | `/api/mode` | `{"mode": "live", "interface": null}` or `{"mode": "simulation"}` |
| POST | `/api/control/start`, `stop`, `reset` | Control the current mode |
| POST | `/api/simulate/{attack}` | Run a test attack; names are in `/api/options` |
| GET | `/api/interfaces` | Network cards |
| GET | `/api/events`, `/api/alerts` | History. Filter with `mode`, `severity`, `limit` and more |
| PATCH | `/api/alerts/{id}/acknowledge` | Acknowledge one alert |
| POST | `/api/alerts/acknowledge-all` | Acknowledge everything on screen |
| GET | `/api/analytics/timeline` | Totals per minute |
| WS | `/ws` | `init`, `traffic`, `stats` and `state` messages |

## Development

```bash
# tests (the live capture test needs Linux and root, and is skipped otherwise)
cd backend
pip install -r requirements-dev.txt
python -m pytest

# dashboard with instant reload, while run.py is running
cd frontend
npm install
npm run dev        # http://localhost:5173
npm run build      # updates backend/orion/web
```

To add a service, add a line to `SERVICES` in [services.py](backend/orion/services.py). To add a detector, write a `_my_rule` method in [detector.py](backend/orion/detector.py) that returns a `Finding` or `None`, call it from `analyze` or `_tcp`, and add an attack to the simulator to test it.

## Privacy

- Nothing leaves your computer. ORION sends no lookups of its own.
- Only requests from the dashboard's own address are accepted, so other websites open in your browser can't read captured traffic.
- Packet contents are checked in memory and never saved. Passwords are never copied into alerts.
- Addresses, site names and page paths are saved in `orion.db`. Stop ORION and delete the file to erase them.

## License

MIT, see [LICENSE](LICENSE).
