"""
Simulation mode: a small pretend office network.

It produces real Ethernet frames as bytes. They go through the same parser and
detectors as live traffic; nothing here ever labels its own packets as attacks.
Nothing is sent to your network. Attackers use the documentation-only address
ranges 203.0.113.0/24 and 198.51.100.0/24.
"""

import heapq
import random
import string
import time

from . import frames as f
from .packets import ETHERNET

GATEWAY, GATEWAY_MAC = "192.168.1.1", "a4:2b:8c:10:00:01"
SERVER, SERVER_MAC = "192.168.1.10", "3c:ec:ef:20:00:10"
HOSTS = {f"192.168.1.{20 + i}": f"f0:18:98:30:00:{20 + i:02x}" for i in range(8)}

SITES = [
    ("rr4---sn-4g5e6nsz.googlevideo.com", "142.250.74.110", 6), ("www.youtube.com", "142.250.74.78", 3),
    ("www.google.com", "142.250.74.36", 5), ("meet.google.com", "142.250.74.46", 2),
    ("ipv4-c001-dxb001-ix.1.oca.nflxvideo.net", "45.57.40.1", 4), ("open.spotify.com", "35.186.224.25", 3),
    ("web.whatsapp.com", "157.240.195.60", 4), ("scontent.cdninstagram.com", "157.240.195.63", 3),
    ("us04web.zoom.us", "170.114.52.2", 2), ("teams.microsoft.com", "52.113.194.132", 3),
    ("gateway.discord.gg", "162.159.135.234", 2), ("github.com", "140.82.121.4", 3),
    ("app.slack.com", "18.159.197.225", 3), ("claude.ai", "160.79.104.10", 2),
    ("registry.npmjs.org", "104.16.25.34", 1), ("www.linkedin.com", "13.107.42.14", 2),
    ("cdn.steamstatic.com", "23.55.161.20", 1), ("www.wikipedia.org", "185.15.59.224", 2),
    ("ctldl.windowsupdate.com", "199.232.210.172", 1), ("www.thenationalnews.com", "104.18.20.15", 2),
]

SCENARIOS = {
    "port_scan": "Port scan", "stealth_scan": "Stealth scan", "syn_flood": "SYN flood",
    "icmp_flood": "Ping flood", "arp_spoof": "ARP spoofing", "brute_force": "SSH brute force",
    "dns_tunnel": "DNS tunneling", "dga": "Malware domains", "credentials": "Password leak",
    "backdoor": "Backdoor connection",
}


class SimulatedSource:
    mode = "simulation"
    interface = None

    def __init__(self, seed: int | None = None, auto_attacks: bool = True, clock=time.time):
        self.rng = random.Random(seed)
        self.auto_attacks, self.clock = auto_attacks, clock
        self.error, self.dropped = None, 0
        self._heap, self._seq = [], 0

    def start(self) -> None:
        now = self.clock()
        self._heap, self._deck = [], []
        self._next = {self._session: now, self._background: now + 0.3}
        if self.auto_attacks:
            self._next[self._auto_attack] = now + 6
        for ip, mac in [(GATEWAY, GATEWAY_MAC), (SERVER, SERVER_MAC), *HOSTS.items()]:
            self._put(now, f.arp(mac, f.BROADCAST, ip, ip, 2))

    def stop(self) -> None:
        self._heap = []

    def poll(self, limit: int) -> list[tuple[float, str, bytes]]:
        """Every frame that is due by now, oldest first."""
        now = self.clock()
        for make, due in self._next.items():
            due = max(due, now - 2)                         # skip ahead after a sleep
            while due <= now:
                due += make(due)
            self._next[make] = due
        out = []
        while self._heap and self._heap[0][0] <= now and len(out) < limit:
            ts, _, frame = heapq.heappop(self._heap)
            out.append((ts, ETHERNET, frame))
        return out

    def _put(self, ts: float, frame: bytes) -> None:
        self._seq += 1
        heapq.heappush(self._heap, (ts, self._seq, frame))

    def _host(self) -> tuple[str, str]:
        return self.rng.choice(list(HOSTS.items()))

    def _port(self) -> int:
        return self.rng.randint(49152, 65535)

    # -- normal traffic ------------------------------------------------------

    def _session(self, t: float) -> float:
        """One visit to a website: DNS, handshake, server name, data, close."""
        r, (ip, mac) = self.rng, self._host()
        name, server, _ = r.choices(SITES, [s[2] for s in SITES])[0]
        sport = self._port()
        up = lambda flags, data=b"": f.tcp(mac, GATEWAY_MAC, ip, server, sport, 443, flags, data)
        down = lambda flags, data=b"": f.tcp(GATEWAY_MAC, mac, server, ip, 443, sport, flags, data, 56)
        dport = self._port()
        self._put(t, f.udp(mac, GATEWAY_MAC, ip, GATEWAY, dport, 53, f.dns(name)))
        self._put(t + .012, f.udp(GATEWAY_MAC, mac, GATEWAY, ip, 53, dport, f.dns(name, server)))
        t += .02
        for frame in (up("S"), down("SA"), up("A"), up("PA", f.client_hello(name)), down("A")):
            self._put(t, frame)
            t += r.uniform(.004, .02)
        for _ in range(r.randint(4, 28)):
            self._put(t, down("A", b"\x17\x03\x03" + bytes(r.randint(400, 1440))))
            t += r.uniform(.002, .06)
            if r.random() < .5:
                self._put(t, up("A", b"\x17\x03\x03" + bytes(r.randint(20, 200)) if r.random() < .3 else b""))
        self._put(t, up("FA"))
        self._put(t + .02, down("FA"))
        return r.expovariate(1 / .45)

    def _background(self, t: float) -> float:
        """The quiet chatter every network has."""
        r, (ip, mac) = self.rng, self._host()
        kind = r.randrange(7)
        if kind == 0:
            self._put(t, f.arp(mac, f.BROADCAST, ip, GATEWAY, 1))
            self._put(t + .001, f.arp(GATEWAY_MAC, mac, GATEWAY, ip, 2))
        elif kind == 1:
            port = self._port()
            self._put(t, f.udp(mac, GATEWAY_MAC, ip, "162.159.200.1", port, 123, bytes(48)))
            self._put(t + .03, f.udp(GATEWAY_MAC, mac, "162.159.200.1", ip, 123, port, bytes(48), 56))
        elif kind == 2:
            self._put(t, f.udp(mac, "01:00:5e:00:00:fb", ip, "224.0.0.251", 5353, 5353,
                               f.dns("_airplay._tcp.local"), 255))
        elif kind == 3:
            self._put(t, f.icmp(mac, GATEWAY_MAC, ip, GATEWAY, 8))
            self._put(t + .002, f.icmp(GATEWAY_MAC, mac, GATEWAY, ip, 0))
        else:
            port, sport = r.choice([445, 5432, 22]), self._port()
            for i, (a, b, flags, size) in enumerate((
                    (0, 1, "S", 0), (1, 0, "SA", 0), (0, 1, "A", 0),
                    (0, 1, "PA", 180), (1, 0, "PA", 900), (0, 1, "FA", 0))):
                ends = [(mac, ip, sport), (SERVER_MAC, SERVER, port)]
                s, d = ends[a], ends[b]
                self._put(t + i * .003, f.tcp(s[0], d[0], s[1], d[1], s[2], d[2], flags, bytes(size)))
        return r.uniform(.3, 1.4)

    # -- attacks -------------------------------------------------------------

    def _auto_attack(self, t: float) -> float:
        if not self._deck:
            self._deck = list(SCENARIOS)
            self.rng.shuffle(self._deck)
        self.attack(self._deck.pop(), t)
        return self.rng.uniform(14, 26)

    def attack(self, scenario: str, t: float | None = None) -> None:
        """Queue one attack. Raises KeyError for an unknown name."""
        if scenario not in SCENARIOS:
            raise KeyError(scenario)
        getattr(self, f"_attack_{scenario}")(self.clock() if t is None else t)

    def _outsider(self) -> str:
        return f"{self.rng.choice(['203.0.113', '198.51.100'])}.{self.rng.randint(2, 250)}"

    def _attack_port_scan(self, t):
        src, sport = self._outsider(), self._port()
        for i, port in enumerate(self.rng.sample(range(1, 10000), 90)):
            self._put(t + i * .04, f.tcp(GATEWAY_MAC, SERVER_MAC, src, SERVER, sport, port, "S", ttl=49))
            self._put(t + i * .04 + .001, f.tcp(SERVER_MAC, GATEWAY_MAC, SERVER, src, port, sport, "RA"))

    def _attack_stealth_scan(self, t):
        src, flags = self._outsider(), self.rng.choice(["", "F", "FPU"])
        for i, port in enumerate(self.rng.sample(range(1, 10000), 40)):
            self._put(t + i * .05, f.tcp(GATEWAY_MAC, SERVER_MAC, src, SERVER, 40000, port, flags, ttl=49))

    def _attack_syn_flood(self, t):
        for i in range(1200):
            self._put(t + i * .003, f.tcp(GATEWAY_MAC, SERVER_MAC, self._outsider(), SERVER,
                                          self._port(), 443, "S", ttl=48))

    def _attack_icmp_flood(self, t):
        src = self._outsider()
        for i in range(500):
            self._put(t + i * .008, f.icmp(GATEWAY_MAC, SERVER_MAC, src, SERVER, 8, 50))

    def _attack_arp_spoof(self, t):
        ip, mac = self._host()
        evil = "de:ad:be:ef:13:37"
        self._put(t, f.arp(GATEWAY_MAC, mac, GATEWAY, ip, 2))
        for i in range(12):
            self._put(t + .5 + i * .5, f.arp(evil, mac, GATEWAY, ip, 2))

    def _attack_brute_force(self, t):
        src = self._outsider()
        for i in range(45):
            at, sport = t + i * .12, 30000 + i
            self._put(at, f.tcp(GATEWAY_MAC, SERVER_MAC, src, SERVER, sport, 22, "S", ttl=47))
            self._put(at + .002, f.tcp(SERVER_MAC, GATEWAY_MAC, SERVER, src, 22, sport, "SA"))
            self._put(at + .06, f.tcp(GATEWAY_MAC, SERVER_MAC, src, SERVER, sport, 22, "PA", bytes(80), 47))

    def _attack_dns_tunnel(self, t):
        ip, mac = self._host()
        for i in range(70):
            chunk = "".join(self.rng.choices("abcdef0123456789", k=40))
            self._put(t + i * .07, f.udp(mac, GATEWAY_MAC, ip, GATEWAY, self._port(), 53,
                                         f.dns(f"{chunk}.x.sync-relay.example")))

    def _attack_dga(self, t):
        ip, mac = self._host()
        for i in range(14):
            label = "".join(self.rng.choices("bcdfghjklmnpqrstvwxz" + string.digits, k=16))
            self._put(t + i * .25, f.udp(mac, GATEWAY_MAC, ip, GATEWAY, self._port(), 53,
                                         f.dns(f"{label}.{self.rng.choice(['info', 'biz', 'top'])}")))

    def _attack_credentials(self, t):
        ip, mac = self._host()
        body = b"username=demo&password=not-a-real-password"
        request = (b"POST /login HTTP/1.1\r\nHost: intranet.example\r\nContent-Length: "
                   + str(len(body)).encode() + b"\r\n\r\n" + body)
        self._put(t, f.tcp(mac, GATEWAY_MAC, ip, self._outsider(), self._port(), 80, "PA", request))

    def _attack_backdoor(self, t):
        ip, mac = self._host()
        dst, sport = self._outsider(), self._port()
        for i in range(5):
            self._put(t + i * 1.0, f.tcp(mac, GATEWAY_MAC, ip, dst, sport + i - 5, 4444, "S"))
