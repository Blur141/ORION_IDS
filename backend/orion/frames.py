"""Builds raw network frames. Used by the simulator and the tests."""

import os
import socket
import struct

BROADCAST = "ff:ff:ff:ff:ff:ff"
_BITS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32}


def _eth(src: str, dst: str, ethertype: int) -> bytes:
    unhex = lambda m: bytes.fromhex(m.replace(":", ""))
    return unhex(dst) + unhex(src) + struct.pack("!H", ethertype)


def _checksum(d: bytes) -> int:
    d += b"\0" * (len(d) % 2)
    total = sum(struct.unpack(f"!{len(d) // 2}H", d))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip(src_mac, dst_mac, src, dst, proto, body, ttl):
    if ":" in src:
        head = struct.pack("!IHBB", 6 << 28, len(body), proto, ttl)
        head += socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
        return _eth(src_mac, dst_mac, 0x86DD) + head + body
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0x4000, ttl, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", _checksum(head)) + head[12:]
    return _eth(src_mac, dst_mac, 0x0800) + head + body


def tcp(src_mac, dst_mac, src, dst, sport, dport, flags="A", payload=b"", ttl=64):
    bits = sum(_BITS[f] for f in flags)
    head = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, bits, 64240, 0, 0)
    return _ip(src_mac, dst_mac, src, dst, 6, head + payload, ttl)


def udp(src_mac, dst_mac, src, dst, sport, dport, payload=b"", ttl=64):
    head = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return _ip(src_mac, dst_mac, src, dst, 17, head + payload, ttl)


def icmp(src_mac, dst_mac, src, dst, kind=8, ttl=64):
    body = struct.pack("!BBHHH", kind, 0, 0, 1, 1) + b"orion-ping" * 5
    body = body[:2] + struct.pack("!H", _checksum(body)) + body[4:]
    return _ip(src_mac, dst_mac, src, dst, 58 if ":" in src else 1, body, ttl)


def arp(src_mac, dst_mac, sender_ip, target_ip, op=1):
    unhex = lambda m: bytes.fromhex(m.replace(":", ""))
    target_mac = b"\0" * 6 if op == 1 else unhex(dst_mac)
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + unhex(src_mac)
    body += socket.inet_aton(sender_ip) + target_mac + socket.inet_aton(target_ip)
    return _eth(src_mac, dst_mac, 0x0806) + body


def dns(name: str, answer: str | None = None) -> bytes:
    """A DNS query, or a response with one A record when answer is given."""
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack("!HH", 1, 1)
    head = struct.pack("!6H", 0x1234, 0x8180 if answer else 0x0100, 1, 1 if answer else 0, 0, 0)
    if answer:
        q += struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(answer)
    return head + q


def client_hello(host: str, padding: int = 0) -> bytes:
    """A minimal TLS ClientHello. Padding goes before the server name."""
    name = host.encode()
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    pad = struct.pack("!HH", 21, padding) + b"\0" * padding if padding else b""
    ext = pad + sni
    body = b"\x03\x03" + os.urandom(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0"
    body += struct.pack("!H", len(ext)) + ext
    shake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(shake)) + shake
