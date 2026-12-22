"""
Raw frame -> plain dict.

Works directly on bytes instead of building Scapy layer objects, which is far
faster, and means live capture and the simulator share exactly one code path.
Keys starting with "_" are for the detectors only and never leave the process.
"""

import socket
import struct
from collections import OrderedDict

ETHERNET, RAW_IP = "ethernet", "raw_ip"

PORT_LABELS = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS",
    138: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP", 443: "HTTPS",
    445: "SMB", 465: "SMTP", 500: "IKE", 587: "SMTP", 993: "IMAP", 995: "POP3",
    1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 4500: "IPsec",
    5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 27017: "MongoDB",
}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
_FLAGS = ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"))
_FLAG_NAMES = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}
_IPV6_EXTENSIONS = {0, 43, 60}


def _mac(raw: bytes) -> str:
    return raw.hex(":")


def flag_string(bits: int) -> str:
    return "".join(ch for bit, ch in _FLAGS if bits & bit)


def _dns_name(msg: bytes, pos: int) -> tuple[str, int]:
    """Read a possibly compressed DNS name. Returns (name, next position)."""
    labels, end, hops = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = struct.unpack_from("!H", msg, pos)[0] & 0x3FFF
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        pos += 1
        if length == 0:
            break
        labels.append(msg[pos:pos + length].decode("ascii", "replace"))
        pos += length
        if len(labels) > 127:
            raise ValueError("DNS name too long")
    return ".".join(labels).lower(), end if end is not None else pos


def parse_dns(msg: bytes) -> dict | None:
    """Return {query, response, answers} or None if this is not valid DNS."""
    try:
        _, flags, questions, answers, _, _ = struct.unpack_from("!6H", msg, 0)
        if questions == 0 and answers == 0:
            return None
        pos, query = 12, None
        for _ in range(min(questions, 4)):
            name, pos = _dns_name(msg, pos)
            pos += 4
            query = query or name
        ips = []
        for _ in range(min(answers, 32)):
            _, pos = _dns_name(msg, pos)
            rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, pos)
            pos += 10
            rdata = msg[pos:pos + rdlen]
            if rtype == 1 and rdlen == 4:
                ips.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28 and rdlen == 16:
                ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
            pos += rdlen
    except (IndexError, ValueError, struct.error, OSError):
        return None
    return {"query": query, "response": bool(flags & 0x8000), "answers": ips}


def is_client_hello(data: bytes) -> bool:
    return len(data) > 5 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def parse_sni(data: bytes) -> tuple[str | None, bool]:
    """
    Read the server name from a TLS ClientHello.
    Returns (hostname or None, True if more bytes are needed to be sure).
    """
    if not is_client_hello(data):
        return None, False
    try:
        pos = 5 + 38
        pos += 1 + data[pos]                                   # session id
        pos += 2 + struct.unpack_from("!H", data, pos)[0]      # cipher suites
        pos += 1 + data[pos]                                   # compression
        end = pos + 2 + struct.unpack_from("!H", data, pos)[0]
        pos += 2
        while pos + 4 <= end:
            etype, elen = struct.unpack_from("!HH", data, pos)
            pos += 4
            if etype == 0:
                nlen = struct.unpack_from("!H", data, pos + 3)[0]
                name = data[pos + 5:pos + 5 + nlen]
                if len(name) < nlen:
                    return None, True
                return name.decode("ascii", "replace").lower() or None, False
            pos += elen
        return None, False
    except (IndexError, struct.error):
        return None, True


class PacketParser:
    """
    Stateful only for one reason: current browsers send a ClientHello that is
    larger than one TCP segment, so the server name can arrive in the second.
    """

    MAX_HELLOS = 512
    MAX_HELLO_BYTES = 16384

    def __init__(self):
        self._hellos: OrderedDict[tuple, bytes] = OrderedDict()

    def parse(self, ts: float, data: bytes, link: str = ETHERNET) -> dict | None:
        """Returns None for frames ORION does not analyse (STP, LLDP, damaged...)."""
        out = {
            "ts": ts, "size": len(data), "transport": None, "protocol": None,
            "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
            "src_mac": None, "dst_mac": None, "ttl": None, "flags": None,
            "dns_query": None, "sni": None, "http_host": None, "info": "",
            "_payload": b"", "_dns": None, "_arp_op": None, "_icmp_type": None,
        }
        try:
            if link == ETHERNET:
                out["dst_mac"], out["src_mac"] = _mac(data[:6]), _mac(data[6:12])
                ethertype, pos = struct.unpack_from("!H", data, 12)[0], 14
                while ethertype in (0x8100, 0x88A8):           # VLAN tags
                    ethertype = struct.unpack_from("!H", data, pos + 2)[0]
                    pos += 4
            else:
                ethertype, pos = (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
            if ethertype == 0x0806:
                return self._arp(data[pos:], out)
            if ethertype == 0x0800:
                return self._ipv4(data[pos:], out)
            if ethertype == 0x86DD:
                return self._ipv6(data[pos:], out)
        except (IndexError, struct.error, OSError, ValueError):
            pass
        return None

    # -- network layer -------------------------------------------------------

    def _arp(self, d: bytes, out: dict) -> dict | None:
        op = struct.unpack_from("!H", d, 6)[0]
        if len(d) < 28:
            return None
        sender, target = socket.inet_ntoa(d[14:18]), socket.inet_ntoa(d[24:28])
        out.update(transport="ARP", protocol="ARP", src_ip=sender, dst_ip=target,
                   src_mac=_mac(d[8:14]), _arp_op=op)
        out["info"] = (f"{sender} is at {out['src_mac']}" if op == 2
                       else f"Who has {target}? Tell {sender}")
        return out

    def _ipv4(self, d: bytes, out: dict) -> dict | None:
        ihl = (d[0] & 0x0F) * 4
        total = struct.unpack_from("!H", d, 2)[0] or len(d)    # 0 with TCP offload
        if d[0] >> 4 != 4 or ihl < 20 or len(d) < 20:
            return None
        out["ttl"], proto = d[8], d[9]
        out["src_ip"], out["dst_ip"] = socket.inet_ntoa(d[12:16]), socket.inet_ntoa(d[16:20])
        fragment_offset = struct.unpack_from("!H", d, 6)[0] & 0x1FFF
        return self._transport(proto, d[ihl:total], out, fragment_offset > 0)

    def _ipv6(self, d: bytes, out: dict) -> dict | None:
        if d[0] >> 4 != 6 or len(d) < 40:
            return None
        plen, nxt, out["ttl"] = struct.unpack_from("!HBB", d, 4)
        out["src_ip"] = socket.inet_ntop(socket.AF_INET6, d[8:24])
        out["dst_ip"] = socket.inet_ntop(socket.AF_INET6, d[24:40])
        body, later_fragment = d[40:40 + plen] if plen else d[40:], False
        while nxt in _IPV6_EXTENSIONS or nxt == 44:
            if nxt == 44:
                later_fragment = struct.unpack_from("!H", body, 2)[0] >> 3 > 0
                nxt, body = body[0], body[8:]
            else:
                nxt, body = body[0], body[(body[1] + 1) * 8:]
        return self._transport(nxt, body, out, later_fragment)

    # -- transport layer -----------------------------------------------------

    def _transport(self, proto: int, d: bytes, out: dict, later_fragment: bool) -> dict:
        if later_fragment:
            out.update(transport="FRAG", protocol="IP fragment", info="IP fragment")
        elif proto == 6:
            self._tcp(d, out)
        elif proto == 17:
            self._udp(d, out)
        elif proto in (1, 58):
            name = "ICMP" if proto == 1 else "ICMPv6"
            kinds = ({8: "Echo request", 0: "Echo reply", 3: "Destination unreachable",
                      11: "Time exceeded"} if proto == 1 else
                     {128: "Echo request", 129: "Echo reply", 134: "Router advertisement",
                      135: "Neighbour solicitation", 136: "Neighbour advertisement"})
            out.update(transport=name, protocol=name, _icmp_type=d[0],
                       info=kinds.get(d[0], f"{name} type {d[0]}"))
        else:
            name = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 132: "SCTP"}.get(proto, f"IP {proto}")
            out.update(transport=name, protocol=name, info=name)
        return out

    def _tcp(self, d: bytes, out: dict) -> None:
        sport, dport, _, _, offset, flags = struct.unpack_from("!HHIIBB", d, 0)
        payload = d[(offset >> 4) * 4:]
        out.update(transport="TCP", src_port=sport, dst_port=dport,
                   flags=flag_string(flags), _payload=payload)
        out["protocol"] = PORT_LABELS.get(dport) or PORT_LABELS.get(sport) or "TCP"
        names = " ".join(_FLAG_NAMES[c] for c in out["flags"]) or "No flags"
        out["info"] = f"{names}, {len(payload)} bytes of data" if payload else names
        if not payload:
            return
        if payload.startswith(HTTP_METHODS):
            out["protocol"] = "HTTP"
            head = payload.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
            words = head[0].decode("ascii", "replace").split(" ")
            # The query string can hold secrets, so only the path is kept.
            out["info"] = f"{words[0]} {words[1].split('?')[0][:80] if len(words) > 1 else ''}"
            for line in head[1:]:
                if line[:5].lower() == b"host:":
                    host = line[5:].strip().decode("ascii", "replace").lower()
                    out["http_host"] = host.rsplit(":", 1)[0] if "]" not in host else host
                    break
        elif payload.startswith(b"HTTP/1."):
            out["protocol"] = "HTTP"
            out["info"] = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")[:80]
        elif 53 in (sport, dport) and len(payload) > 2:
            self._dns(payload[2:], out)
        else:
            self._tls(payload, out)

    def _tls(self, payload: bytes, out: dict) -> None:
        key = (out["src_ip"], out["src_port"], out["dst_ip"], out["dst_port"])
        if is_client_hello(payload):
            buffered = payload
        elif key in self._hellos:
            buffered = self._hellos.pop(key) + payload
        else:
            return
        out["protocol"], out["info"] = "HTTPS", "TLS Client Hello"
        sni, incomplete = parse_sni(buffered)
        if sni:
            self._hellos.pop(key, None)
            out["sni"], out["info"] = sni, f"TLS Client Hello, {sni}"
        elif incomplete and len(buffered) < self.MAX_HELLO_BYTES:
            self._hellos[key] = buffered
            while len(self._hellos) > self.MAX_HELLOS:
                self._hellos.popitem(last=False)

    def _udp(self, d: bytes, out: dict) -> None:
        sport, dport = struct.unpack_from("!HH", d, 0)
        payload = d[8:]
        out.update(transport="UDP", src_port=sport, dst_port=dport, _payload=payload)
        label = PORT_LABELS.get(dport) or PORT_LABELS.get(sport) or "UDP"
        out["protocol"] = "QUIC" if label == "HTTPS" else label
        out["info"] = f"{len(payload)} bytes of data"
        if label in ("DNS", "mDNS", "LLMNR"):
            self._dns(payload, out)

    @staticmethod
    def _dns(msg: bytes, out: dict) -> None:
        dns = parse_dns(msg)
        if not dns:
            return
        out["_dns"], out["dns_query"] = dns, dns["query"]
        if dns["response"]:
            shown = ", ".join(dns["answers"][:2]) or "no address"
            out["info"] = f"Response {dns['query'] or ''} {shown}".replace("  ", " ")
        else:
            out["info"] = f"Query {dns['query']}"
