import socket
import sys
import time

import pytest
from fastapi.testclient import TestClient

from orion import capture
from orion.api import create_app
from orion.capture import CaptureError, LiveSource


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "t.db")), base_url="http://localhost") as c:
        yield c


def wait(check, seconds=8):
    end = time.time() + seconds
    while time.time() < end:
        if result := check():
            return result
        time.sleep(.1)
    raise AssertionError("timed out")


def total(c):
    return c.get("/api/status").json()["stats"]["total"]


def test_simulation_stream_attack_and_acknowledge(client):
    assert client.get("/api/status").json()["mode"] == "simulation"
    with client.websocket_connect("ws://localhost/ws") as ws:
        assert ws.receive_json()["type"] == "init"
        client.post("/api/simulate/credentials")
        while not (msg := ws.receive_json())["data"].get("alerts"):
            pass
        text = str(msg)
        assert "not-a-real-password" not in text and "_payload" not in text
    alert = wait(lambda: client.get("/api/alerts?severity=malicious").json())[0]
    assert alert["type"] == "Credential Leak" and alert["mode"] == "simulation"
    assert client.patch(f"/api/alerts/{alert['id']}/acknowledge").status_code == 200
    assert client.get("/api/alerts?acknowledged=true").json()[0]["id"] == alert["id"]
    assert client.patch("/api/alerts/99999/acknowledge").status_code == 404
    assert client.post("/api/simulate/nope").status_code == 404
    assert wait(lambda: client.get("/api/events?limit=5").json())
    assert wait(lambda: client.get("/api/analytics/timeline").json())[0]["packets"] > 0


def test_one_alert_per_attack(client):
    client.post("/api/simulate/icmp_flood")
    time.sleep(3)
    floods = [a for a in client.get("/api/alerts").json() if a["type"] == "ICMP Flood"]
    assert len(floods) == 1 and floods[0]["count"] > 50


def test_stop_start_reset(client):
    wait(lambda: total(client) > 20)
    assert client.post("/api/control/stop").json()["state"] == "stopped"
    n = total(client)
    time.sleep(.5)
    assert total(client) == n
    assert client.post("/api/simulate/dga").status_code == 409
    client.post("/api/control/start")
    wait(lambda: total(client) > n)
    client.post("/api/control/stop")
    client.post("/api/control/reset")
    assert total(client) == 0


def test_failed_switch_keeps_simulation_running(client, monkeypatch):
    def refuse(self):
        raise CaptureError("permission", "Needs admin", "Use sudo")
    monkeypatch.setattr(LiveSource, "start", refuse)
    wait(lambda: total(client) > 5)
    r = client.post("/api/mode", json={"mode": "live"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "permission"
    assert client.get("/api/status").json()["mode"] == "simulation"
    n = total(client)
    wait(lambda: total(client) > n)


def test_switching_never_mixes_the_two_modes(client, monkeypatch, caplog):
    from orion import frames as f
    from orion.simulator import SimulatedSource

    class FakeLive(LiveSource):
        def start(self):
            self.interface = "fake0"

        def stop(self):
            time.sleep(.4)                                          # a slow driver

        def poll(self, limit):
            return [(time.time(), "ethernet", f.udp("02:00:00:00:00:01", "02:00:00:00:00:02",
                                                    "10.9.9.9", "10.9.9.8", 1, 45678, b"x"))]

    slow = SimulatedSource.stop
    monkeypatch.setattr(SimulatedSource, "stop", lambda self: (time.sleep(.4), slow(self)))
    monkeypatch.setattr("orion.engine.LiveSource", FakeLive)
    for mode in ("live", "simulation") * 2:
        client.post("/api/mode", json={"mode": mode})
        time.sleep(.3)
    events = client.get("/api/events?limit=1000").json()
    assert {e["mode"] for e in events} == {"live", "simulation"}
    assert all((e["src_ip"] == "10.9.9.9") == (e["mode"] == "live") for e in events)
    assert "Pipeline error" not in caplog.text


def test_failed_live_start_never_shows_simulated_data(tmp_path, monkeypatch):
    def refuse(self):
        raise CaptureError("permission", "Needs admin", "Use sudo")
    monkeypatch.setattr(LiveSource, "start", refuse)
    with TestClient(create_app(str(tmp_path / "t.db"), "live"), base_url="http://localhost") as c:
        time.sleep(.5)
        s = c.get("/api/status").json()
        assert (s["mode"], s["state"], s["stats"]["total"]) == ("live", "error", 0)


def test_other_websites_are_refused(client):
    evil = {"origin": "https://evil.example"}
    assert client.get("/api/status", headers=evil).status_code == 403
    assert client.post("/api/control/stop", headers=evil).status_code == 403
    assert client.get("/api/status", headers={"host": "evil.example"}).status_code == 403
    with pytest.raises(Exception):
        with client.websocket_connect("ws://localhost/ws", headers=evil) as ws:
            ws.receive_json()
    assert client.get("/api/status", headers={"origin": "http://localhost:5173"}).status_code == 200


def test_error_messages_name_the_cause():
    assert capture._explain(PermissionError("x"), "e").code == "permission"
    assert capture._explain(RuntimeError("Sniffing and sending packets is not available at layer 2: "
                                         "winpcap is not installed"), "e").code == "no_driver"
    assert capture._explain(OSError("boom"), "e").code == "interface"


def windows(monkeypatch, **conf):
    from types import SimpleNamespace as NS
    card = lambda n, d, *ips: NS(name=n, description=d, network_name=rf"\Device\NPF_{{{n}}}", ip=ips[0] if ips else "",
                                 ips={4: list(ips), 6: []})
    fake = NS(use_pcap=True, cache_pcapiflist={"x": 1}, ifaces={i: c for i, c in enumerate([
        card("Loop", "Microsoft KM-TEST Loopback Adapter"), card("Virtual", "VMware", "169.254.3.4"),
        card("Ethernet 2", "Hyper-V", "172.20.0.1"), card("Wi-Fi", "Intel Wi-Fi 6", "192.168.1.5")])})
    fake.__dict__.update(conf)
    monkeypatch.setattr(capture.sys, "platform", "win32")
    monkeypatch.setattr(capture, "_scapy", lambda: fake)
    return fake


def start_error():
    with pytest.raises(CaptureError) as e:
        LiveSource().start()
    return e.value


def test_windows_without_npcap_says_so(monkeypatch):
    windows(monkeypatch, use_pcap=False)
    assert start_error().code == "no_driver" and "Npcap" in start_error().fix


def test_windows_npcap_limited_to_administrators(monkeypatch):
    windows(monkeypatch, cache_pcapiflist={})
    monkeypatch.setattr(capture, "_is_admin", lambda: False)
    assert start_error().code == "permission"


def test_windows_picks_the_card_with_internet(monkeypatch):
    windows(monkeypatch)
    monkeypatch.setattr(capture, "_outgoing_ip", lambda: "192.168.1.5")
    assert "Wi-Fi" in capture.default_interface()
    assert capture.list_interfaces()[0]["name"] == "Wi-Fi"
    monkeypatch.setattr(capture, "_outgoing_ip", lambda: None)              # offline
    assert "Ethernet 2" in capture.default_interface()


# -- real packets: needs Linux and root --------------------------------------

def can_capture():
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()
        return sys.platform == "linux"
    except (AttributeError, OSError):
        return False


def has_libpcap():
    from ctypes.util import find_library
    return bool(find_library("pcap"))


@pytest.fixture(params=["native", "pcap"])
def backend(request):
    """Windows reads packets through Scapy's pcap sockets, so the same code runs here with libpcap."""
    from scapy.all import conf
    if request.param == "pcap":
        if not has_libpcap():
            pytest.skip("needs libpcap")
        conf.use_pcap = True
    yield request.param
    conf.use_pcap = False


@pytest.mark.skipif(not can_capture(), reason="needs Linux and root")
def test_live_capture_and_switching(client, backend):
    from scapy.all import conf
    assert ("libpcap" in conf.L2listen.__module__) == (backend == "pcap")
    import threading
    threads = lambda: sum(t.name == "orion-capture" for t in threading.enumerate())
    assert client.post("/api/mode", json={"mode": "live", "interface": "nope0"}).status_code == 409
    for _ in range(3):
        r = client.post("/api/mode", json={"mode": "live", "interface": "lo"})
        assert r.json()["mode"] == "live" and threads() == 1
        assert client.post("/api/mode", json={"mode": "simulation"}).json()["mode"] == "simulation"
        assert threads() == 0
    client.post("/api/mode", json={"mode": "live", "interface": "lo"})
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(50):
        out.sendto(b"orion-live-test", ("127.0.0.1", 45678))
    seen = wait(lambda: [e for e in client.get("/api/events?mode=live&limit=1000").json() if e["dst_port"] == 45678])
    time.sleep(1.2)
    seen = [e for e in client.get("/api/events?mode=live&limit=1000").json() if e["dst_port"] == 45678]
    assert 1 <= len(seen) <= 50                                     # loopback packets are not doubled
    for port in range(20000, 20060):                                # a real connect() scan of localhost
        s = socket.socket()
        s.settimeout(.2)
        s.connect_ex(("127.0.0.1", port))
        s.close()
    scan = wait(lambda: [a for a in client.get("/api/alerts?mode=live").json() if a["type"] == "Port Scan"])
    assert scan[0]["severity"] == "malicious"
