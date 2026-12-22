import random

from scapy.all import (ARP, DNS, DNSQR, DNSRR, IP, TCP, UDP, Dot1Q, Ether, ICMPv6EchoRequest, IPv6,
                       IPv6ExtHdrDestOpt, Raw)

from orion import frames as f
from orion.packets import PacketParser, parse_dns
from orion.services import identify, match_domain

A, B = "02:00:00:00:00:01", "02:00:00:00:00:02"


def parse(pkt):
    return PacketParser().parse(1.0, bytes(pkt))


def test_agrees_with_scapy_built_packets():
    p = parse(Ether() / IP(src="192.168.1.5", dst="8.8.8.8", ttl=61) / TCP(sport=5555, dport=3306, flags="SA"))
    assert (p["src_ip"], p["dst_ip"], p["src_port"], p["dst_port"]) == ("192.168.1.5", "8.8.8.8", 5555, 3306)
    assert (p["transport"], p["protocol"], p["flags"], p["ttl"]) == ("TCP", "MySQL", "SA", 61)
    p = parse(Ether() / Dot1Q(vlan=7) / IPv6(src="2001:db8::1", dst="2001:db8::2") / IPv6ExtHdrDestOpt() / UDP(sport=9, dport=443))
    assert (p["protocol"], p["src_ip"], p["dst_port"]) == ("QUIC", "2001:db8::1", 443)
    assert parse(Ether() / IPv6() / ICMPv6EchoRequest())["info"] == "Echo request"
    p = parse(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc=A, pdst="10.0.0.9"))
    assert (p["protocol"], p["src_ip"], p["src_mac"]) == ("ARP", "10.0.0.1", A)


def test_dns_with_compression():
    msg = bytes(DNS(qr=1, qd=DNSQR(qname="www.Example.com"),
                    an=[DNSRR(rrname="www.example.com", rdata="1.2.3.4"),
                        DNSRR(rrname="www.example.com", type="AAAA", rdata="2001:db8::5")]))
    d = parse_dns(msg)
    assert d["query"] == "www.example.com" and d["answers"] == ["1.2.3.4", "2001:db8::5"]
    assert parse_dns(b"\0" * 5 + b"\1" + b"\0" * 6 + b"\xc0\x0c") is None      # endless pointer loop


def test_server_name_split_over_two_segments():
    hello = f.client_hello("www.youtube.com", padding=1700)
    parser = PacketParser()
    args = (A, B, "10.0.0.2", "9.9.9.9", 50000, 443, "PA")
    assert parser.parse(1, f.tcp(*args, hello[:1400]))["sni"] is None
    assert parser.parse(1, f.tcp(*args, hello[1400:]))["sni"] == "www.youtube.com"
    assert not parser._hellos


def test_garbage_never_raises():
    rng = random.Random(1)
    good = [f.tcp(A, B, "1.1.1.1", "2.2.2.2", 1, 443, "PA", f.client_hello("a.com")),
            f.udp(A, B, "1.1.1.1", "2.2.2.2", 1, 53, f.dns("a.com", "1.2.3.4")), f.arp(A, B, "1.1.1.1", "2.2.2.2")]
    parser = PacketParser()
    for _ in range(20000):
        d = bytearray(rng.choice(good))
        for _ in range(rng.randint(1, 6)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        parser.parse(1, bytes(d[:rng.randint(0, len(d))]))


def test_http_query_string_is_not_shown():
    p = parse(Ether() / IP() / TCP(dport=80) / Raw(b"GET /a?password=hunter2 HTTP/1.1\r\nHost: X.com:80\r\n\r\n"))
    assert p["http_host"] == "x.com" and p["info"] == "GET /a"


def test_most_specific_service_wins():
    assert match_domain("meet.google.com")[0] == "Google Meet"
    assert match_domain("r1.googlevideo.com")[0] == "YouTube"
    assert match_domain("teams.microsoft.com")[0] == "Microsoft Teams"
    assert match_domain("notgoogle.com") is None
    p = parse(Ether() / IP(src="10.0.0.2", dst="9.9.9.9") / TCP(dport=443))
    assert identify(p, None, "open.spotify.com") == ("Spotify", "streaming")
