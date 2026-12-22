"""
Threat detection.

Every rule reads packet timestamps, never the wall clock, so results are the
same for live traffic, simulated traffic and tests. All per-host memory is
bounded, so a flood with spoofed addresses cannot exhaust RAM.

Rules match on the transport ("TCP"), not on the display label ("HTTPS").
"""

import base64
import math
import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass

from .net import is_external, is_group, is_local
from .packets import HTTP_METHODS
from .services import match_domain


@dataclass(frozen=True)
class Finding:
    type: str
    severity: str           # "suspicious" or "malicious"
    score: int              # 0-100
    description: str
    src: str | None
    dst: str | None
    key: tuple              # packets with the same key belong to one alert


@dataclass
class Thresholds:
    syn_flood_per_sec: int = 100
    icmp_flood_per_sec: int = 50
    scan_ports: int = 20
    scan_ports_malicious: int = 40
    scan_window: float = 30.0
    stealth_ports: int = 5
    sweep_hosts: int = 25
    sweep_window: float = 10.0
    brute_attempts: int = 15
    brute_window: float = 30.0
    tunnel_names: int = 15
    tunnel_names_malicious: int = 40
    tunnel_window: float = 30.0
    dga_domains: int = 3
    dga_window: float = 60.0
    arp_memory: float = 300.0
    low_ttl: int = 3


BACKDOOR_PORTS = {1337: "common backdoor", 4444: "Metasploit default",
                  6666: "IRC botnet", 6667: "IRC botnet", 31337: "Back Orifice"}
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 1433: "SQL Server",
              3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC"}
# Inside a network, apps open many database connections. Interactive logins don't.
LAN_AUTH_PORTS = {21, 22, 23, 3389, 5900}
SENSITIVE_PORTS = {**AUTH_PORTS, 445: "file sharing", 6379: "Redis", 27017: "MongoDB"}
RISKY_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq")
PRIVATE_SUFFIXES = (".local", ".internal", ".lan", ".home", ".localdomain", ".arpa", ".test")
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}

_SECRET_FIELD = re.compile(rb"(?i)(?:^|[?&\s\"'{,])(password|passwd|pwd|api[_-]?key)[\"']?\s*[=:]\s*[\"']?[^\s&\"']{3,}")
_BASIC_AUTH = re.compile(rb"(?i)\r\nauthorization:\s*basic\s+([a-z0-9+/=]{6,})")
_CLEAR_LOGIN = re.compile(rb"(?i)^PASS \S+")


class Window:
    """Distinct values seen in the last `span` seconds."""

    __slots__ = ("span", "seen")
    LIMIT = 4096

    def __init__(self, span: float):
        self.span, self.seen = span, OrderedDict()

    def add(self, ts: float, value) -> int:
        self.seen[value] = ts
        self.seen.move_to_end(value)
        while self.seen:
            oldest = next(iter(self.seen))
            if ts - self.seen[oldest] <= self.span and len(self.seen) <= self.LIMIT:
                break
            del self.seen[oldest]
        return len(self.seen)


class Rate:
    """Number of events in the last second."""

    __slots__ = ("times",)

    def __init__(self):
        self.times = deque(maxlen=5000)

    def add(self, ts: float) -> int:
        self.times.append(ts)
        while self.times and ts - self.times[0] > 1.0:
            self.times.popleft()
        return len(self.times)


class Table(OrderedDict):
    """key -> tracker, forgetting the least recently used key when full."""

    def __init__(self, factory, limit: int = 5000):
        super().__init__()
        self.factory, self.limit = factory, limit

    def at(self, key):
        if key in self:
            self.move_to_end(key)
        else:
            self[key] = self.factory()
            if len(self) > self.limit:
                self.popitem(last=False)
        return self[key]


def base_domain(name: str) -> str:
    parts = name.split(".")
    take = 3 if len(parts) > 2 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2 else 2
    return ".".join(parts[-take:])


def looks_generated(label: str) -> bool:
    """Does a domain label look like malware made it up (e.g. xk7qz9vb2mwp)?"""
    if len(label) < 12 or label.startswith("xn--") or "-" in label:
        return False
    counts = Counter(label)
    entropy = -sum(c / len(label) * math.log2(c / len(label)) for c in counts.values())
    letters = [c for c in label if c.isalpha()]
    digits = len(label) - len(letters)
    vowels = sum(c in "aeiou" for c in letters) / max(1, len(letters))
    return entropy >= 3.2 and (vowels < 0.2 or digits >= 3)


class DetectionEngine:
    def __init__(self, thresholds: Thresholds | None = None):
        self.t = thresholds or Thresholds()
        self.reset()

    def reset(self) -> None:
        t = self.t
        self._arp = OrderedDict()                           # ip -> [mac, last seen]
        self._syn = Table(Rate)                             # (dst, port)
        self._syn_sources = Table(lambda: Window(1.0))
        self._icmp = Table(Rate)                            # (src, dst)
        self._scan = Table(lambda: Window(t.scan_window))   # (src, dst)
        self._stealth = Table(lambda: Window(t.scan_window))
        self._sweep = Table(lambda: Window(t.sweep_window))  # (src, port)
        self._logins = Table(lambda: Window(t.brute_window))  # (src, dst, port)
        self._tunnel = Table(lambda: Window(t.tunnel_window))  # (src, domain)
        self._dga = Table(lambda: Window(t.dga_window))     # src

    def analyze(self, p: dict) -> Finding | None:
        """The most serious finding for this packet, or None if it looks normal."""
        kind = p["transport"]
        if kind == "TCP":
            found = [*self._tcp(p)]
        elif kind == "ARP":
            found = [self._arp_spoof(p)]
        elif kind in ("ICMP", "ICMPv6"):
            found = [self._icmp_flood(p)]
        else:
            found = []
        if p["_dns"]:
            found += self._dns(p)
        found = [f for f in found if f]
        return max(found, key=lambda f: (f.severity == "malicious", f.score)) if found else None

    # -- ARP -----------------------------------------------------------------

    def _arp_spoof(self, p: dict) -> Finding | None:
        ip, mac, ts = p["src_ip"], p["src_mac"], p["ts"]
        if ip == "0.0.0.0":                                 # address probe, no claim
            return None
        known = self._arp.get(ip)
        if not known or known[0] == mac or ts - known[1] > self.t.arp_memory:
            self._arp[ip] = [mac, ts]
            self._arp.move_to_end(ip)
            if len(self._arp) > 5000:
                self._arp.popitem(last=False)
            return None
        if known[0].startswith("02:42:") and mac.startswith("02:42:"):
            return None                                     # Docker recycles addresses
        return Finding(
            "ARP Spoofing", "malicious", 90,
            f"{ip} belongs to {known[0]}, but {mac} now claims it. "
            "Someone may be intercepting traffic on this network.",
            ip, p["dst_ip"], ("arp", ip, mac))

    # -- TCP -----------------------------------------------------------------

    def _tcp(self, p: dict):
        flags = p["flags"]
        if "S" in flags and "A" not in flags:
            yield self._syn_flood(p)
            yield self._port_scan(p)
            yield self._host_sweep(p)
            yield self._brute_force(p)
            yield self._port_access(p)
        elif flags in ("", "F", "FPU"):
            yield self._stealth_scan(p)
        if p["_payload"]:
            yield self._credentials(p)
        if is_external(p["src_ip"]) and p["ttl"] and p["ttl"] <= self.t.low_ttl:
            yield Finding("Low TTL", "suspicious", 40,
                          f"TCP packet from {p['src_ip']} arrived with TTL {p['ttl']}. "
                          "Possible route tracing or a forged packet.",
                          p["src_ip"], p["dst_ip"], ("ttl", p["src_ip"]))

    def _syn_flood(self, p):
        # Counted per target: flood sources are usually forged, targets are not.
        target = (p["dst_ip"], p["dst_port"])
        rate = self._syn.at(target).add(p["ts"])
        sources = self._syn_sources.at(target).add(p["ts"], p["src_ip"])
        if rate < self.t.syn_flood_per_sec:
            return None
        who = p["src_ip"] if sources == 1 else f"{sources} addresses"
        return Finding("SYN Flood", "malicious", 92,
                       f"{rate} connection requests per second to {target[0]} port {target[1]} "
                       f"from {who}. Likely denial of service.",
                       p["src_ip"] if sources == 1 else None, target[0], ("syn", *target))

    def _port_scan(self, p):
        src, dst = p["src_ip"], p["dst_ip"]
        ports = self._scan.at((src, dst)).add(p["ts"], p["dst_port"])
        if ports < self.t.scan_ports:
            return None
        bad = ports >= self.t.scan_ports_malicious
        return Finding("Port Scan", "malicious" if bad else "suspicious", min(95, 50 + ports),
                       f"{src} tried {ports} different ports on {dst} within "
                       f"{self.t.scan_window:.0f} seconds.", src, dst, ("scan", src, dst))

    def _stealth_scan(self, p):
        src, dst = p["src_ip"], p["dst_ip"]
        ports = self._stealth.at((src, dst)).add(p["ts"], p["dst_port"])
        if ports < self.t.stealth_ports:
            return None
        name = {"": "NULL", "F": "FIN", "FPU": "Xmas"}[p["flags"]]
        return Finding("Stealth Scan", "malicious", 88,
                       f"{name} scan: {src} probed {ports} ports on {dst} with TCP flags that "
                       "normal software never sends.", src, dst, ("stealth", src, dst))

    def _host_sweep(self, p):
        src, dst, port = p["src_ip"], p["dst_ip"], p["dst_port"]
        if not is_local(dst):                               # browsing hits many hosts
            return None
        hosts = self._sweep.at((src, port)).add(p["ts"], dst)
        if hosts < self.t.sweep_hosts:
            return None
        return Finding("Host Sweep", "suspicious", 72,
                       f"{src} tried port {port} on {hosts} local devices within "
                       f"{self.t.sweep_window:.0f} seconds.", src, None, ("sweep", src, port))

    def _brute_force(self, p):
        src, dst, port = p["src_ip"], p["dst_ip"], p["dst_port"]
        if port not in AUTH_PORTS or (is_local(src) and port not in LAN_AUTH_PORTS):
            return None
        tries = self._logins.at((src, dst, port)).add(p["ts"], p["src_port"])
        if tries < self.t.brute_attempts:
            return None
        return Finding("Brute Force", "malicious", 88,
                       f"{src} opened {tries} {AUTH_PORTS[port]} connections to {dst} within "
                       f"{self.t.brute_window:.0f} seconds. Possible password guessing.",
                       src, dst, ("brute", src, dst, port))

    def _port_access(self, p):
        src, dst, port = p["src_ip"], p["dst_ip"], p["dst_port"]
        if port in BACKDOOR_PORTS:
            return Finding("Backdoor Port", "suspicious", 65,
                           f"{src} opened a connection to {dst} port {port} "
                           f"({BACKDOOR_PORTS[port]}).", src, dst, ("backdoor", src, dst, port))
        if port in SENSITIVE_PORTS and is_external(src) and is_local(dst):
            return Finding("Exposed Service", "suspicious", 45,
                           f"{src} on the internet reached {SENSITIVE_PORTS[port]} "
                           f"(port {port}) on {dst}.", src, dst, ("exposed", src, dst, port))
        return None

    def _credentials(self, p):
        data, port = p["_payload"][:4096], p["dst_port"]
        what = None
        if port in (21, 110) and _CLEAR_LOGIN.match(data):
            what = f"{'FTP' if port == 21 else 'POP3'} password"
        elif data.startswith(HTTP_METHODS) or port in (80, 8000, 8080):
            basic = _BASIC_AUTH.search(data)
            field = _SECRET_FIELD.search(data)
            if basic and self._is_basic(basic.group(1)):
                what = "HTTP Basic login"
            elif field:
                what = f"'{field.group(1).decode().lower()}' field"
        if not what:
            return None
        # The value itself is deliberately never copied anywhere.
        return Finding("Credential Leak", "malicious", 95,
                       f"{p['src_ip']} sent a readable {what} to {p['dst_ip']} port {port} "
                       "without encryption.", p["src_ip"], p["dst_ip"],
                       ("creds", p["src_ip"], p["dst_ip"], port))

    @staticmethod
    def _is_basic(token: bytes) -> bool:
        try:
            return b":" in base64.b64decode(token, validate=True)
        except ValueError:
            return False

    # -- ICMP and DNS --------------------------------------------------------

    def _icmp_flood(self, p):
        if p["_icmp_type"] not in ((8,) if p["transport"] == "ICMP" else (128,)):
            return None
        rate = self._icmp.at((p["src_ip"], p["dst_ip"])).add(p["ts"])
        if rate < self.t.icmp_flood_per_sec:
            return None
        return Finding("ICMP Flood", "malicious", 85,
                       f"{p['src_ip']} is sending {rate} pings per second to {p['dst_ip']}.",
                       p["src_ip"], p["dst_ip"], ("icmp", p["src_ip"], p["dst_ip"]))

    def _dns(self, p):
        name = p["_dns"]["query"]
        if (p["_dns"]["response"] or not name or "." not in name or is_group(p["dst_ip"])
                or name.endswith(PRIVATE_SUFFIXES) or match_domain(name)):
            return
        src, ts, base = p["src_ip"], p["ts"], base_domain(name)
        sub = name[: -len(base) - 1]
        if len(sub) >= 24:
            count = self._tunnel.at((src, base)).add(ts, sub)
            if count >= self.t.tunnel_names:
                bad = count >= self.t.tunnel_names_malicious
                yield Finding("DNS Tunneling", "malicious" if bad else "suspicious",
                              min(90, 65 + count // 3),
                              f"{src} looked up {count} long, unique names under {base}. "
                              "Data may be hidden inside DNS.", src, p["dst_ip"], ("tunnel", src, base))
        if looks_generated(base.split(".")[0]):
            count = self._dga.at(src).add(ts, base)
            if count >= self.t.dga_domains:
                yield Finding("DNS Anomaly", "suspicious", min(85, 65 + count),
                              f"{src} looked up {count} random-looking domains, most recently "
                              f"{base}. Malware does this to find its server.",
                              src, p["dst_ip"], ("dga", src))
        if base.endswith(RISKY_TLDS):
            yield Finding("Risky Domain", "suspicious", 40,
                          f"{src} looked up {name}. This top-level domain is often abused.",
                          src, p["dst_ip"], ("tld", src, base))
