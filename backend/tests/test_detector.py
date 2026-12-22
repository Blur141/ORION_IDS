import pytest

from orion import frames as f
from orion.detector import DetectionEngine, looks_generated
from orion.packets import PacketParser
from orion.simulator import SimulatedSource

A, B = "a4:00:00:00:00:01", "a4:00:00:00:00:02"
OUT, LAN, LAN2 = "203.0.113.9", "192.168.1.10", "192.168.1.20"


def run(items):
    """items: (time, frame). Returns the set of (type, severity) raised."""
    parser, det = PacketParser(), DetectionEngine()
    found = [det.analyze(parser.parse(ts, frame)) for ts, frame in items]
    return {(x.type, x.severity) for x in found if x}


def types(items):
    return {t for t, _ in run(items)}


def syn(src, dst, sport, dport, **kw):
    return f.tcp(A, B, src, dst, sport, dport, "S", **kw)


@pytest.mark.parametrize("port", [443, 80, 9999])
def test_syn_flood_on_any_port_including_forged_sources(port):
    assert "SYN Flood" in types((i * .005, syn(OUT, LAN, 1000 + i, port)) for i in range(200))
    assert "SYN Flood" in types((i * .005, syn(f"198.51.100.{i % 250}", LAN, 1, port)) for i in range(200))
    assert not types((i * .05, syn(LAN, OUT, 1000 + i, port)) for i in range(200))


def test_port_scan_from_outside_and_inside():
    for src in (OUT, LAN2):
        assert ("Port Scan", "malicious") in run((i * .1, syn(src, LAN, 1, 7000 + i)) for i in range(50))
    assert not types((i * 5, syn(OUT, LAN, 1, 7000 + i)) for i in range(50))          # spread over minutes


@pytest.mark.parametrize("flags", ["", "F", "FPU"])
def test_stealth_scan(flags):
    assert types((i, f.tcp(A, B, OUT, LAN, 1, 100 + i, flags)) for i in range(6)) == {"Stealth Scan"}


def test_host_sweep_only_inside():
    assert "Host Sweep" in types((i * .1, syn(LAN, f"192.168.1.{30 + i}", 1, 445)) for i in range(30))
    assert not types((i * .1, syn(LAN, f"9.9.9.{30 + i}", 1, 443)) for i in range(30))


def test_brute_force():
    assert ("Brute Force", "malicious") in run((i, syn(OUT, LAN, 2000 + i, 22)) for i in range(20))
    assert "Brute Force" in types((i, syn(LAN2, LAN, 2000 + i, 3389)) for i in range(20))
    assert not types((i, syn(LAN2, LAN, 2000 + i, 5432)) for i in range(20))          # connection pool
    assert "Brute Force" not in types((i, syn(OUT, LAN, 2000, 22)) for i in range(20))  # retransmissions


def test_exposed_service_and_backdoor():
    assert types([(0, syn(OUT, LAN, 1, 3306))]) == {"Exposed Service"}
    assert not types([(0, syn(LAN2, LAN, 1, 3306))])
    assert types([(0, syn(LAN, OUT, 1, 4444))]) == {"Backdoor Port"}
    assert not types([(0, f.tcp(A, B, OUT, LAN, 443, 4444, "A"))])                      # just a client port


def test_icmp_flood_counts_requests_only():
    assert types((i * .01, f.icmp(A, B, OUT, LAN)) for i in range(80)) == {"ICMP Flood"}
    assert types((i * .01, f.icmp(A, B, "2001:db8::1", "2001:db8::2", 128)) for i in range(80)) == {"ICMP Flood"}
    assert not types((i * .01, f.icmp(A, B, OUT, LAN, 0)) for i in range(80))


def test_arp_spoofing():
    first = (0, f.arp(A, B, "192.168.1.1", LAN, 2))
    assert types([first, (5, f.arp(B, A, "192.168.1.1", LAN, 2))]) == {"ARP Spoofing"}
    assert not types([first, (900, f.arp(B, A, "192.168.1.1", LAN, 2))])                # address reassigned
    assert not types([first, (5, f.arp(A, B, "192.168.1.1", LAN, 2))])


def test_dns_rules():
    q = lambda name: f.udp(A, B, LAN, "192.168.1.1", 5000, 53, f.dns(name))
    tunnel = [(i * .1, q(f"{i:032x}.evil.example")) for i in range(50)]
    assert run(tunnel) == {("DNS Tunneling", "suspicious"), ("DNS Tunneling", "malicious")}
    assert not types((i * .1, q(f"{i:032x}.cloudfront.net")) for i in range(50))
    assert types((i, q(f"xk7qz9vb2mw{i}pt.info")) for i in range(4)) == {"DNS Anomaly"}
    assert types([(0, q("free-stuff.tk"))]) == {"Risky Domain"}
    for word in ("internationalbank", "thenationalnews", "stackoverflow", "programmableweb"):
        assert not looks_generated(word)


def test_credentials_are_found_but_never_repeated():
    def find(data, port=80):
        return DetectionEngine().analyze(PacketParser().parse(0, f.tcp(A, B, LAN, OUT, 1, port, "PA", data)))
    for data, port in [(b"POST /l HTTP/1.1\r\n\r\nuser=a&password=hunter2", 80),
                       (b'POST /l HTTP/1.1\r\n\r\n{"password": "hunter2"}', 9000),
                       (b"GET / HTTP/1.1\r\nAuthorization: Basic dTpodW50ZXIy\r\n\r\n", 80),
                       (b"PASS hunter2\r\n", 21)]:
        hit = find(data, port)
        assert hit.type == "Credential Leak"
        assert "hunter2" not in hit.description and "dTpod" not in hit.description
    assert find(b"GET /forgot-password HTTP/1.1\r\n\r\n") is None


def test_low_ttl():
    assert types([(0, f.tcp(A, B, OUT, LAN, 1, 80, "A", ttl=2))]) == {"Low TTL"}
    assert not types([(0, f.tcp(A, B, LAN2, LAN, 1, 80, "A", ttl=2))])


def test_memory_is_bounded_under_spoofed_flood():
    parser, det = PacketParser(), DetectionEngine()
    for i in range(30000):
        ip = f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.7"
        det.analyze(parser.parse(i * 1e-4, syn(ip, LAN, 1, 22)))
    assert max(len(t) for t in (det._scan, det._logins, det._sweep, det._syn)) <= 5000


# -- the simulator, through the real detectors -------------------------------

class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def simulate(seconds, scenario=None, seed=1):
    clock = Clock()
    src = SimulatedSource(seed, auto_attacks=False, clock=clock)
    src.start()
    if scenario:
        src.attack(scenario)
    items = []
    for _ in range(int(seconds * 10)):
        items += [(ts, d) for ts, _, d in src.poll(10**6)]
        clock.now += .1
    assert all(PacketParser().parse(ts, d) for ts, d in items)
    return items


def test_an_hour_of_normal_traffic_raises_nothing():
    items = simulate(3600)
    assert len(items) > 100_000
    assert types(items) == set()


@pytest.mark.parametrize("scenario,expected", [
    ("port_scan", "Port Scan"), ("stealth_scan", "Stealth Scan"), ("syn_flood", "SYN Flood"),
    ("icmp_flood", "ICMP Flood"), ("arp_spoof", "ARP Spoofing"), ("brute_force", "Brute Force"),
    ("dns_tunnel", "DNS Tunneling"), ("dga", "DNS Anomaly"), ("credentials", "Credential Leak"),
    ("backdoor", "Backdoor Port")])
def test_every_simulated_attack_is_detected(scenario, expected):
    for seed in range(5):
        assert expected in types(simulate(8, scenario, seed))
