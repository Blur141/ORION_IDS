"""
Source -> parser -> detector -> dashboard and database.

The engine has one source at a time. Switching mode opens the new source first;
if that fails, the old one keeps running. Counters, detector memory and the
visible feed are cleared on every switch, so the two kinds of data never mix.
"""

import asyncio
import logging
import time
from collections import Counter, OrderedDict, deque

from . import __version__
from .capture import CaptureError, LiveSource
from .detector import DetectionEngine
from .net import is_group, is_local
from .packets import PacketParser
from .services import identify
from .simulator import SCENARIOS, SimulatedSource
from .storage import Storage

log = logging.getLogger("orion.engine")

TICK = 0.1                  # seconds between dashboard updates
BATCH = 4000                # most packets examined per tick
FEED_NORMAL, FEED_FLAGGED = 25, 25   # most packets shown and saved per tick
ALERT_QUIET = 60.0          # an alert that is silent this long is finished
SEVERITIES = ("info", "suspicious", "malicious")


class Engine:
    def __init__(self, storage: Storage, server_port: int | None = None):
        self.storage, self.server_port = storage, server_port
        self.mode, self.state = "simulation", "stopped"
        self.interface: str | None = None
        self.error: dict | None = None
        self.source = None
        self.detector = DetectionEngine()
        self.listeners: set[asyncio.Queue] = set()
        self._lock = asyncio.Lock()
        self._tasks: list[asyncio.Task] = []
        self._next_alert_id = storage.next_alert_id()
        self._save_events: list[dict] = []
        self._save_alerts: dict[int, dict] = {}
        self._save_minutes: dict[tuple, list[int]] = {}
        self._clear()

    # -- lifecycle -----------------------------------------------------------

    async def open(self) -> None:
        self._tasks = [asyncio.create_task(self._run()), asyncio.create_task(self._saver())]

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self.source:
            await asyncio.to_thread(self.source.stop)
            self.source = None
        await self.save()

    async def switch(self, mode: str, interface: str | None = None) -> None:
        """Change mode and start. Raises CaptureError and changes nothing on failure."""
        async with self._lock:
            new = LiveSource(interface) if mode == "live" else SimulatedSource()
            await asyncio.to_thread(new.start)
            # No await until everything has changed: the pipeline must never see
            # one mode's source together with the other mode's name or counters.
            old, self.source = self.source, new
            self.mode, self.interface = mode, new.interface
            self.state, self.error = "running", None
            self._clear()
            self._publish("init", self.snapshot())
            if old:
                await asyncio.to_thread(old.stop)
            log.info("Mode: %s", mode)

    async def start(self) -> None:
        """Continue in the current mode, keeping the counters."""
        async with self._lock:
            if self.state == "running":
                return
            new = LiveSource(self.interface) if self.mode == "live" else SimulatedSource()
            await asyncio.to_thread(new.start)
            self.source, self.interface = new, new.interface
            self.state, self.error = "running", None
            self._started = time.time()
            self._publish("state", self.status())

    async def stop(self) -> None:
        async with self._lock:
            await self._halt("stopped")

    async def _halt(self, state: str) -> None:
        old, self.source = self.source, None
        if self.state == "running":
            self._elapsed += time.time() - self._started
        self.state = state
        if old:
            await asyncio.to_thread(old.stop)
        self._publish("state", self.status())

    def fail(self, mode: str, interface: str | None, error: CaptureError) -> None:
        """Start-up in live mode failed: say so rather than show simulated data."""
        self.mode, self.interface = mode, interface
        self.state, self.error = "error", error.as_dict()

    async def reset(self) -> None:
        async with self._lock:
            self._clear()
            self._publish("init", self.snapshot())

    def simulate(self, scenario: str) -> None:
        self.source.attack(scenario)

    def _clear(self) -> None:
        self.parser = PacketParser()
        self.detector.reset()
        self.packets: deque[dict] = deque(maxlen=300)
        self.alerts: OrderedDict[int, dict] = OrderedDict()
        self.history: deque[dict] = deque(maxlen=120)
        self._open_alerts: dict[tuple, dict] = {}
        self._names: OrderedDict[str, str] = OrderedDict()
        self._totals = Counter()
        self._protocols, self._talkers = Counter(), Counter()
        self._second = Counter()
        self._second_at = time.monotonic()
        self._seq = 0
        self._elapsed, self._started = 0.0, time.time()

    # -- views ---------------------------------------------------------------

    def status(self) -> dict:
        return {"mode": self.mode, "state": self.state, "interface": self.interface, "error": self.error,
                "version": __version__}

    def stats(self) -> dict:
        last = self.history[-1] if self.history and self.state == "running" else {}
        running = time.time() - self._started if self.state == "running" else 0
        return {
            "total": self._totals["packets"], "bytes": self._totals["bytes"],
            **{s: self._totals[s] for s in SEVERITIES},
            "packets_per_sec": last.get("packets", 0), "bytes_per_sec": last.get("bytes", 0),
            "dropped": self.source.dropped if self.source else 0,
            "uptime": self._elapsed + running,
            "protocols": [{"name": n, "count": c} for n, c in self._protocols.most_common(8)],
            "talkers": [{"ip": ip, "name": self._names.get(ip), "count": c}
                        for ip, c in self._talkers.most_common(8)],
        }

    def snapshot(self) -> dict:
        return {"status": self.status(), "stats": self.stats(), "history": list(self.history),
                "packets": list(self.packets), "alerts": list(self.alerts.values())}

    def _publish(self, kind: str, data) -> None:
        for queue in list(self.listeners):
            try:
                queue.put_nowait({"type": kind, "data": data})
            except asyncio.QueueFull:                       # client too slow: it reconnects
                self.listeners.discard(queue)
                queue.get_nowait()
                queue.put_nowait(None)

    # -- the pipeline --------------------------------------------------------

    async def _run(self) -> None:
        while True:
            begun = time.monotonic()
            try:
                if self.state == "running" and self.source:
                    if self.source.error:
                        self.error = self.source.error.as_dict()
                        async with self._lock:
                            await self._halt("error")
                    else:
                        self._tick()
            except Exception:
                log.exception("Pipeline error")
            await asyncio.sleep(max(0.005, TICK - (time.monotonic() - begun)))

    def _tick(self) -> None:
        normal, flagged, changed = deque(maxlen=FEED_NORMAL), deque(maxlen=FEED_FLAGGED), {}
        for ts, link, data in self.source.poll(BATCH):
            pkt = self.parser.parse(ts, data, link)
            if pkt is None or self._is_own_traffic(pkt):
                continue
            finding = self.detector.analyze(pkt)
            event = self._record(pkt, finding)
            (flagged if finding else normal).append(event)
            if finding:
                alert = self._raise(ts, finding)
                changed[alert["id"]] = alert
        feed = sorted([*normal, *flagged], key=lambda e: e["id"])
        if feed:
            self.packets.extend(feed)
            self._save_events.extend(feed)
            self._save_alerts.update(changed)
            self._publish("traffic", {"packets": feed, "alerts": [dict(a) for a in changed.values()]})
        now = time.monotonic()
        if now - self._second_at >= 1:
            self._close_second(now - self._second_at)
            self._second_at = now

    def _is_own_traffic(self, p: dict) -> bool:
        """The dashboard's own connection would otherwise feed itself for ever."""
        if self.mode != "live" or not self.server_port:
            return False
        ours = self.source.local_ips
        return ((p["src_port"] == self.server_port and p["src_ip"] in ours)
                or (p["dst_port"] == self.server_port and p["dst_ip"] in ours))

    def _record(self, p: dict, finding) -> dict:
        self._learn_names(p)
        src_name, dst_name = self._names.get(p["src_ip"]), self._names.get(p["dst_ip"])
        service, category = identify(p, src_name, dst_name)
        severity = finding.severity if finding else "info"
        self._totals.update(("packets", severity))
        self._totals["bytes"] += p["size"]
        self._second.update(("packets", severity))
        self._second["bytes"] += p["size"]
        self._protocols[p["protocol"]] += 1
        if p["src_ip"]:
            self._talkers[p["src_ip"]] += 1
            if len(self._talkers) > 5000:                   # keep the busiest under a spoofed flood
                self._talkers = Counter(dict(self._talkers.most_common(1000)))
        self._seq += 1
        return {
            "id": self._seq, "mode": self.mode,
            **{k: v for k, v in p.items() if not k.startswith("_")},
            # For the map: True inside the network, False outside, None for broadcasts.
            "src_local": self._inside(p["src_ip"]),
            "dst_local": self._inside(p["dst_ip"]),
            "src_name": src_name, "dst_name": dst_name, "service": service, "category": category,
            "severity": severity, "attack_type": finding.type if finding else None,
        }

    def _inside(self, ip: str) -> bool | None:
        if is_group(ip):
            return None
        # This computer can have a public address, above all with IPv6.
        return is_local(ip) or ip in getattr(self.source, "local_ips", ())

    def _learn_names(self, p: dict) -> None:
        """Names come from DNS answers and TLS already on the wire; ORION sends no lookups."""
        pairs = []
        if p["_dns"] and p["_dns"]["response"] and p["_dns"]["query"]:
            pairs = [(ip, p["_dns"]["query"]) for ip in p["_dns"]["answers"]]
        host = p["sni"] or p["http_host"]
        if host:
            pairs.append((p["dst_ip"], host))
        for ip, name in pairs:
            self._names[ip] = name
            self._names.move_to_end(ip)
            if len(self._names) > 10_000:
                self._names.popitem(last=False)

    def _raise(self, ts: float, f) -> dict:
        """One alert per attack, with a counter, instead of one alert per packet."""
        alert = self._open_alerts.get(f.key)
        if alert and ts - alert["last_ts"] <= ALERT_QUIET:
            alert["count"] += 1
            alert["last_ts"] = ts
            if f.severity == "malicious" and alert["severity"] != "malicious":
                alert.update(severity="malicious", acknowledged=False)
            if f.score >= alert["score"]:
                alert.update(score=f.score, description=f.description, src_ip=f.src)
            return alert
        alert = {"id": self._next_alert_id, "ts": ts, "last_ts": ts, "mode": self.mode, "type": f.type,
                 "severity": f.severity, "score": f.score, "src_ip": f.src, "dst_ip": f.dst,
                 "description": f.description, "count": 1, "acknowledged": False}
        self._next_alert_id += 1
        self._open_alerts[f.key] = self.alerts[alert["id"]] = alert
        while len(self.alerts) > 200:
            self.alerts.popitem(last=False)
        if len(self._open_alerts) > 5000:
            self._open_alerts = {k: a for k, a in self._open_alerts.items()
                                 if ts - a["last_ts"] <= ALERT_QUIET}
        return alert

    def _close_second(self, span: float) -> None:
        s, self._second = self._second, Counter()
        now = time.time()
        point = {"ts": now, "packets": round(s["packets"] / span), "bytes": round(s["bytes"] / span),
                 **{k: s[k] for k in SEVERITIES}}
        self.history.append(point)
        row = self._save_minutes.setdefault((int(now // 60), self.mode), [0] * 5)
        for i, k in enumerate(("packets", "bytes", *SEVERITIES)):
            row[i] += s[k]
        self._publish("stats", {"stats": self.stats(), "point": point})

    # -- persistence ---------------------------------------------------------

    async def acknowledge(self, alert_id: int | None = None) -> bool:
        """Acknowledge one alert, or everything visible when no id is given."""
        ids = [alert_id] if alert_id is not None else [i for i, a in self.alerts.items() if not a["acknowledged"]]
        await self.save()
        found = [await asyncio.to_thread(self.storage.acknowledge, i) for i in ids]
        changed = [self.alerts[i] for i in ids if i in self.alerts]
        for alert in changed:
            alert["acknowledged"] = True
            self._save_alerts[alert["id"]] = alert
        if changed:
            self._publish("traffic", {"packets": [], "alerts": [dict(a) for a in changed]})
        return any(found) or alert_id is None

    async def save(self) -> None:
        events, self._save_events = self._save_events, []
        alerts, self._save_alerts = [dict(a) for a in self._save_alerts.values()], {}
        minutes, self._save_minutes = [(*k, *v) for k, v in self._save_minutes.items()], {}
        if events or alerts or minutes:
            await asyncio.to_thread(self.storage.save, events, alerts, minutes)

    async def _saver(self) -> None:
        while True:
            await asyncio.sleep(1)
            try:
                await self.save()
            except Exception:
                log.exception("Could not save history")


__all__ = ["Engine", "SCENARIOS"]
