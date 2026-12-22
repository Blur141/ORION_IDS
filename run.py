#!/usr/bin/env python3
"""
Starts ORION:  python run.py

The first run creates backend/.venv and installs what is needed.
Use  python run.py --help  for the options.
"""

import argparse
import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
VENV = BACKEND / ".venv"


def own(path: Path) -> None:
    """After sudo, give new files to the person who ran it, so ORION also starts without sudo later."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid and hasattr(os, "geteuid") and os.geteuid() == 0):
        return
    for item in [path, *(path.rglob("*") if path.is_dir() else ())]:
        os.chown(item, int(uid), int(gid), follow_symlinks=False)


def prepare_history(path: Path) -> None:
    try:
        with open(path, "ab"):
            pass
    except OSError as exc:
        sys.exit(f"\n  ORION can't write its history file {path}: {exc.strerror}.\n"
                 "  Delete that file, or use another one with --db FILE\n")
    own(path)


def ensure_environment() -> None:
    """Restart inside backend/.venv, creating it first if necessary."""
    try:
        import fastapi, scapy, uvicorn  # noqa: F401, E401
        return
    except ImportError:
        pass
    python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if os.environ.get("ORION_BOOTSTRAPPED"):
        sys.exit("Setup did not finish. Delete backend/.venv and try again.")
    if not python.exists():
        print("First run: creating backend/.venv ...", flush=True)
        try:
            subprocess.check_call([sys.executable, "-m", "venv", str(VENV)])
        except subprocess.CalledProcessError:
            shutil.rmtree(VENV, ignore_errors=True)
            sys.exit("Python could not create its environment.\n"
                     "On Debian, Ubuntu and Kali run: sudo apt install python3-venv")
    print("Checking dependencies ...", flush=True)
    own(VENV)
    subprocess.check_call([str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check",
                           "-r", str(BACKEND / "requirements.txt")])
    own(VENV)
    env = {**os.environ, "ORION_BOOTSTRAPPED": "1"}
    try:
        sys.exit(subprocess.call([str(python), str(ROOT / "run.py"), *sys.argv[1:]], env=env))
    except KeyboardInterrupt:
        sys.exit(0)


def check_port(port: int) -> None:
    """If something already uses the port, the browser would show that instead of this ORION."""
    import json
    import socket
    import urllib.request
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/api/status", timeout=3) as reply:
            what = f"ORION {json.load(reply)['version']}"
    except Exception:
        what = "Another program"
    sys.exit(f"\n  {what} is already running on port {port}.\n"
             "  Close it first (press Ctrl+C in its terminal window), then start this one again.\n"
             f"  To run both, use: python run.py --port {port + 1}\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="ORION network intrusion detection")
    ap.add_argument("--mode", choices=["simulation", "live"], default="simulation",
                    help="mode to start in; you can switch in the dashboard (default: simulation)")
    ap.add_argument("--interface", help="network interface for live mode (default: the one with internet)")
    ap.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                    help="extra host name or IP the dashboard may be opened with")
    ap.add_argument("--db", default=str(ROOT / "orion.db"), help="history file")
    ap.add_argument("--check", action="store_true", help="test whether live capture works on this computer")
    ap.add_argument("--no-browser", action="store_true", help="do not open the dashboard")
    args = ap.parse_args()

    if not args.check:
        check_port(args.port)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sys.dont_write_bytecode = True                      # no root-owned cache files
    ensure_environment()
    sys.path.insert(0, str(BACKEND))
    import logging
    import uvicorn
    from orion import __version__
    from orion.api import create_app
    from orion.capture import diagnose

    if args.check:
        print(f"\n  ORION {__version__}")
        ok = diagnose(args.interface)
        print()
        sys.exit(0 if ok else 1)
    prepare_history(Path(args.db))

    logging.basicConfig(level=logging.INFO, format="%(levelname)-8s %(message)s")
    app = create_app(args.db, args.mode, args.interface, args.port, tuple(args.allow_host))
    url = f"http://localhost:{args.port}"
    print(f"\n  ORION {__version__} is starting at {url}\n  Press Ctrl+C to stop.\n", flush=True)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("  Warning: ORION has no login. Anyone who can reach this address can see the traffic.\n")
    is_sudo = hasattr(os, "geteuid") and os.geteuid() == 0  # browsers refuse to run as root
    if not args.no_browser and not is_sudo:
        import threading
        threading.Timer(1.5, webbrowser.open, [f"{url}/?v={__version__}"]).start()
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
