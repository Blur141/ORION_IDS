"""
Live mode: reads real packets from a network interface through Scapy's sockets.

The socket is opened *before* start() returns, so a missing driver or missing
permission is reported at once instead of looking like a quiet network.
"""

import collections
import logging
import os
import socket
import sys
import threading
import time

from .packets import ETHERNET, RAW_IP

log = logging.getLogger("orion.capture")


class CaptureError(Exception):
    """Live capture cannot start. `fix` tells the user what to do about it."""

    def __init__(self, code: str, message: str, fix: str):
        super().__init__(message)
        self.code, self.message, self.fix = code, message, fix

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "fix": self.fix}


def _scapy():
    try:
        logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
        from scapy.all import conf
        return conf
    except ImportError as exc:
        raise CaptureError("no_scapy", "Scapy is not installed.",
                           "Run: pip install -r backend/requirements.txt") from exc


def _is_admin() -> bool:
    if sys.platform != "win32":
        return os.geteuid() == 0
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _permission_error() -> CaptureError:
    return CaptureError(
        "permission", "Reading network traffic needs administrator rights.",
        'Close ORION, right-click your terminal, choose "Run as administrator", and start ORION again.'
        if sys.platform == "win32" else "Stop ORION and start it again with: sudo python3 run.py")


def _driver_error() -> CaptureError:
    if sys.platform == "win32":
        return CaptureError(
            "no_driver", "Windows needs a free driver called Npcap before any program can read network traffic, "
            "and ORION can't find it on this computer.",
            "Install Npcap with its default settings, then close ORION and start it again.")
    return CaptureError("no_driver", "The packet capture library (libpcap) is missing.",
                        "Install libpcap with your package manager, then restart ORION.")


def _explain(exc: Exception, interface: str | None) -> CaptureError:
    text = str(exc).lower()
    if isinstance(exc, PermissionError) or any(w in text for w in ("permission", "not permitted", "denied")):
        return _permission_error()
    if any(w in text for w in ("winpcap", "npcap is not", "libpcap is not", "layer 2")):
        return _driver_error()
    return CaptureError("interface", f"Could not open {interface or 'the network card'}: {exc}",
                        "Choose another network card.")


def _check_ready(conf) -> None:
    """Name the real problem first. Without its driver, Scapy on Windows still lists odd, unusable adapters."""
    if sys.platform != "win32":
        return
    if not conf.use_pcap:
        raise _driver_error()
    if not conf.cache_pcapiflist:                           # Npcap may be limited to administrators
        raise _driver_error() if _is_admin() else _permission_error()


def _addresses(iface) -> set[str]:
    found = {ip for ips in (getattr(iface, "ips", None) or {}).values() for ip in ips}
    return found | ({iface.ip} if getattr(iface, "ip", None) else set())


def _id(iface) -> str:
    return str(getattr(iface, "network_name", None) or iface.name)


def _outgoing_ip() -> str | None:
    """Ask the system which address it would use for the internet. Connecting UDP sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))
            return s.getsockname()[0]
    except OSError:
        return None


def default_interface() -> str | None:
    """The network card that carries internet traffic, or else any one that has a usable address."""
    cards = list(_scapy().ifaces.values())
    ip = _outgoing_ip()
    for card in cards:
        if ip and ip in _addresses(card):
            return _id(card)
    usable = [c for c in cards if any(not a.startswith(("127.", "169.254.", "fe80:")) and a not in ("::1", "0.0.0.0")
                                      for a in _addresses(c))]
    return _id(usable[0]) if usable else None


def list_interfaces() -> list[dict]:
    conf = _scapy()
    best, out = default_interface(), []
    for iface in conf.ifaces.values():
        name = _id(iface)
        out.append({"id": name, "name": iface.name,
                    "description": getattr(iface, "description", "") or iface.name,
                    "ip": getattr(iface, "ip", "") or "",
                    "default": name == best})
    # On Windows most entries are filter drivers without an address.
    out = [i for i in out if i["ip"] or i["default"]] or out
    return sorted(out, key=lambda i: (not i["default"], i["name"]))


def diagnose(interface: str | None = None, seconds: float = 5) -> bool:
    """Prints everything that decides whether live capture can work. Used by run.py --check."""
    print(f"  System          {sys.platform}, Python {sys.version.split()[0]}")
    print(f"  Administrator   {'yes' if _is_admin() else 'no'}")
    try:
        conf = _scapy()
        if sys.platform == "win32":
            print(f"  Npcap           {'found' if conf.use_pcap else 'NOT FOUND'}")
        _check_ready(conf)
        print("  Network cards")
        for card in list_interfaces():
            print(f"    {'*' if card['default'] else ' '} {card['description']}  {card['ip']}")
        source = LiveSource(interface)
        source.start()
        print(f"  Listening for {seconds:.0f} seconds ...", flush=True)
        count, end = 0, time.time() + seconds
        while time.time() < end:
            count += len(source.poll(10_000))
            time.sleep(0.1)
        source.stop()
        if source.error:
            raise source.error
    except CaptureError as exc:
        print(f"\n  Live capture does not work yet. {exc.message}\n  {exc.fix}")
        return False
    print(f"  Packets read    {count}\n\n  " + (
        "Live capture works." if count else
        "The card opened, but no packets arrived. Open a website and try again, or choose another card."))
    return count > 0


class LiveSource:
    mode = "live"
    QUEUE_SIZE = 50_000

    def __init__(self, interface: str | None = None):
        self.interface = interface
        self.error: CaptureError | None = None
        self.dropped = 0
        self.local_ips: set[str] = {"127.0.0.1", "::1"}
        self._queue: collections.deque = collections.deque()
        self._stop = threading.Event()
        self._thread = self._sock = None

    def start(self) -> None:
        """Raises CaptureError if packets cannot be read."""
        conf = _scapy()
        _check_ready(conf)
        self.interface = self.interface or default_interface()
        if not self.interface:
            raise CaptureError("interface", "No connected network card was found.",
                               "Connect to a network, or choose a card.")
        if self.interface not in {n for i in conf.ifaces.values() for n in (_id(i), i.name)}:
            raise CaptureError("interface", f"There is no network card called {self.interface}.",
                               "Choose another network card.")
        try:
            try:
                self._sock = conf.L2listen(iface=self.interface, promisc=True)
            except PermissionError:
                raise
            except Exception:                               # some Wi-Fi drivers refuse promiscuous mode
                self._sock = conf.L2listen(iface=self.interface, promisc=False)
        except Exception as exc:
            raise _explain(exc, self.interface) from exc
        for iface in conf.ifaces.values():
            self.local_ips |= _addresses(iface)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="orion-capture", daemon=True)
        self._thread.start()
        log.info("Live capture started on %s", self.interface)

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=3)
        self._thread = None
        self._queue.clear()

    def poll(self, limit: int) -> list[tuple[float, str, bytes]]:
        out = []
        while len(out) < limit:
            try:
                out.append(self._queue.popleft())
            except IndexError:
                break
        return out

    def _run(self) -> None:
        # Three kinds of socket: Linux, Npcap/libpcap (Windows), and BPF (macOS).
        sock = self._sock
        linux = type(sock).__module__.startswith("scapy.arch.linux")
        try:
            if linux:
                sock.ins.setblocking(False)
            elif hasattr(sock, "set_nonblock"):
                sock.set_nonblock(True)
            while not self._stop.is_set():
                if not sock.select([sock], 0.2):
                    continue
                for _ in range(256):
                    try:
                        cls, data, ts = sock.recv_raw()
                    except BlockingIOError:
                        break
                    if data is None:
                        if linux:                           # Scapy skipped a duplicate
                            continue
                        break
                    self._enqueue(cls, data, float(ts or time.time()))
        except Exception as exc:
            if not self._stop.is_set():
                log.error("Live capture stopped: %s", exc)
                self.error = _explain(exc, self.interface)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _enqueue(self, cls, data: bytes, ts: float) -> None:
        link = ETHERNET
        if cls is not None and cls.__name__ not in ("Ether", "Dot3"):
            # VPN tunnels, loopback on Windows and macOS: unwrap to the IP packet.
            if data[:1] and data[0] >> 4 in (4, 6) and cls.__name__ in ("IP", "IPv6", "IPv46"):
                link = RAW_IP
            else:
                try:
                    inner = cls(data).payload
                    data, link = bytes(inner.original), RAW_IP
                    if not data or data[0] >> 4 not in (4, 6):
                        return
                except Exception:
                    return
        if len(self._queue) >= self.QUEUE_SIZE:
            self.dropped += 1
            return
        self._queue.append((ts, link, bytes(data)))
