import { memo, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, AlertTriangle, Bug, Check, DoorOpen, FlaskConical, Ghost, KeyRound, LockOpen, Pause, Play, Radio, ScanSearch,
  Search, ShieldAlert, ShieldCheck, Shovel, Square, Trash2, VenetianMask, Waves, X, Zap,
} from "lucide-react";
import { api, useFetched, useOrion } from "./useOrion";
import { Legend, RankBars, TimeBars } from "./charts";
import { SkyMap } from "./SkyMap";
import { SEVERITY, bytes, duration, minute, number, time } from "./format";

const SERIES = [
  { key: "malicious", name: "Malicious", className: "c-malicious" },
  { key: "suspicious", name: "Suspicious", className: "c-suspicious" },
  { key: "info", name: "Normal", className: "c-info" },
];

export default function App() {
  const orion = useOrion();
  const { status, stats, alerts, packets, connected, ready } = orion;
  const [tab, setTab] = useState("overview");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(null);
  const [problem, setProblem] = useState(null);
  const options = useFetched("/options", { scenarios: {}, categories: {} }, [connected]);

  const mode = status?.mode ?? "simulation";
  const running = status?.state === "running";
  const open = alerts.filter((a) => !a.acknowledged).length;

  // A failed switch leaves the old mode running; a capture that died is in status.error.
  const shown = problem || (status?.error && { ...status.error, title: "Live capture is not running" });

  const run = async (name, path, body, title) => {
    setBusy(name);
    setProblem(null);
    try {
      await api(path, "POST", body);
    } catch (e) {
      setProblem({ ...e, title });
    } finally {
      setBusy(null);
    }
  };
  const switchTo = (next, iface) =>
    run("mode", "/mode", { mode: next, interface: iface ?? null }, `Could not switch to ${next === "live" ? "live capture" : "simulation"}`);
  const showPackets = (text) => { setQuery(text); setTab("traffic"); };

  useEffect(() => {
    document.title = open ? `(${open}) ORION` : "ORION";
  }, [open]);

  if (!ready) {
    return (
      <div className="waiting">
        <Belt />
        <p>Connecting to ORION</p>
        <small>If this takes more than a few seconds, check that <code>python run.py</code> is still running.</small>
      </div>
    );
  }

  const off = !connected || !!busy;
  return (
    <div className={`app mode-${mode} ${running ? "" : "halted"}`}>
      <header>
        <div className="brand"><Belt /><h1>ORION</h1><small>{status.version}</small></div>
        <nav aria-label="Views">
          {[["overview", "Overview"], ["traffic", "Traffic"], ["alerts", "Alerts"], ["analytics", "Analytics"]].map(([id, name]) => (
            <button key={id} aria-current={tab === id ? "page" : undefined} onClick={() => { setQuery(""); setTab(id); }}>
              {name}{id === "alerts" && open > 0 && <span className="count">{open}</span>}
            </button>
          ))}
        </nav>
        <div className="controls">
          {mode === "simulation"
            ? <AttackMenu disabled={off || !running} scenarios={options.scenarios} onProblem={setProblem} />
            : <InterfacePicker status={status} disabled={off} onPick={(i) => switchTo("live", i)} />}
          <ModeSwitch mode={mode} busy={busy === "mode"} disabled={!connected} onSwitch={switchTo} />
          <span className="divider" />
          {running
            ? <button className="icon" data-tip="Stop" aria-label="Stop" disabled={off} onClick={() => run("stop", "/control/stop")}><Square size={17} /></button>
            : <button className="icon go" data-tip="Start" aria-label="Start" disabled={off} onClick={() => run("start", "/control/start", undefined, "Could not start")}><Play size={17} /></button>}
          <button className="icon" data-tip="Clear screen" aria-label="Clear screen" disabled={off} onClick={() => run("reset", "/control/reset")}><Trash2 size={17} /></button>
        </div>
      </header>

      <Figures stats={stats} status={status} running={running} />

      {!connected && <div className="notice" role="alert"><AlertTriangle size={18} /><div><strong>Connection lost</strong>
        <p>Trying to reconnect. The numbers below are from the last update.</p></div></div>}
      {shown && (
        <div className="notice" role="alert">
          <AlertTriangle size={18} />
          <div><strong>{shown.title || "Something went wrong"}</strong><p>{shown.message} {shown.fix}</p></div>
          {shown.code === "no_driver" && <a className="button" href="https://npcap.com/#download" target="_blank" rel="noreferrer">Get Npcap</a>}
          {shown.code === "interface" && mode === "simulation" && <InterfacePicker status={{}} disabled={off} onPick={(i) => switchTo("live", i)} />}
          {mode === "simulation" && problem && <button onClick={() => switchTo("live")}>Try live again</button>}
          {problem && <button className="icon" aria-label="Dismiss" onClick={() => setProblem(null)}><X size={16} /></button>}
        </div>
      )}

      <main>
        {tab === "overview" && (
          <div className="overview">
            <section className="sky">
              <Headline alerts={alerts} open={open} running={running} />
              <SkyMap key={mode} packets={packets} running={running} onPick={showPackets} />
              <div className="head"><h2>Packets per second, last two minutes</h2><Legend series={SERIES} /></div>
              <TimeBars points={orion.history} slots={120} series={SERIES} height={92} timeLabel={time}
                label="Packets per second over the last two minutes, by severity" />
              {stats.dropped > 0 && <p className="warn">Traffic is faster than ORION can read it. {number(stats.dropped)} packets were skipped.</p>}
            </section>
            <section className="side"><h2>Latest alerts</h2><AlertList alerts={alerts.slice(0, 20)} onShow={showPackets} /></section>
          </div>
        )}
        {tab === "traffic" && <Traffic key={query} initial={query} packets={packets} categories={options.categories} running={running} mode={mode} />}
        {tab === "alerts" && <Alerts alerts={alerts} open={open} onShow={showPackets} />}
        {tab === "analytics" && <Analytics stats={stats} history={orion.history} alerts={alerts} mode={mode} />}
      </main>
    </div>
  );
}

/** Orion's belt. */
const Belt = () => (
  <svg className="belt" viewBox="0 0 34 20" aria-hidden="true">
    <circle cx="4" cy="16" r="3" /><circle cx="17" cy="10" r="3.8" /><circle cx="30" cy="4" r="3" />
  </svg>
);

function ModeSwitch({ mode, busy, disabled, onSwitch }) {
  const live = mode === "live";
  return (
    <button className="switch" role="switch" aria-checked={live} aria-label="Live capture" aria-busy={busy}
      data-tip={live ? "Live capture is on. Switch to simulation" : "Simulation is on. Switch to live capture"}
      disabled={busy || disabled} onClick={() => onSwitch(live ? "simulation" : "live")}>
      <span className="thumb" />
      <FlaskConical size={16} className={live ? "" : "on"} />
      <Radio size={16} className={live ? "on" : ""} />
    </button>
  );
}

const ATTACK_ICONS = {
  port_scan: ScanSearch, stealth_scan: Ghost, syn_flood: Waves, icmp_flood: Activity, arp_spoof: VenetianMask,
  brute_force: KeyRound, dns_tunnel: Shovel, dga: Bug, credentials: LockOpen, backdoor: DoorOpen,
};

function AttackMenu({ scenarios, disabled, onProblem }) {
  const [shown, setShown] = useState(false);
  const [sent, setSent] = useState(null);
  const box = useRef(null);

  useEffect(() => {
    if (!shown) return;
    const away = (e) => { if (e.key === "Escape" || (e.type === "pointerdown" && !box.current.contains(e.target))) setShown(false); };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", away);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", away); };
  }, [shown]);

  const launch = async (id) => {
    setShown(false);
    try {
      await api(`/simulate/${id}`, "POST");
      setSent(scenarios[id]);
      setTimeout(() => setSent(null), 2000);
    } catch (e) {
      onProblem({ ...e, title: "Could not run the test attack" });
    }
  };
  return (
    <div className="menu" ref={box}>
      <button aria-expanded={shown} disabled={disabled} onClick={() => setShown(!shown)}>
        {sent ? <><Check size={16} />{sent} started</> : <><Zap size={16} />Test an attack</>}
      </button>
      {shown && (
        <ul>
          {Object.entries(scenarios).map(([id, name]) => {
            const Icon = ATTACK_ICONS[id] || Zap;
            return <li key={id}><button onClick={() => launch(id)}><Icon size={17} />{name}</button></li>;
          })}
        </ul>
      )}
    </div>
  );
}

function InterfacePicker({ status, disabled, onPick }) {
  const interfaces = useFetched("/interfaces", []);
  const current = interfaces.find((i) => i.id === status.interface || i.name === status.interface);
  return (
    <select aria-label="Network card" value={current?.id ?? ""} disabled={disabled} onChange={(e) => onPick(e.target.value)}>
      {!current && <option value="" disabled>Choose a network card</option>}
      {interfaces.map((i) => <option key={i.id} value={i.id}>{i.description}{i.ip ? `, ${i.ip}` : ""}</option>)}
    </select>
  );
}

function Figures({ stats, status, running }) {
  const simulated = status.mode === "simulation";
  return (
    <dl className="figures">
      <div className="source"><dt>{running ? "Reading" : "Stopped"}</dt>
        <dd title={simulated ? "Nothing on this screen comes from your network" : "Real packets from your network"}>
          {simulated ? <FlaskConical size={17} /> : <Radio size={17} />}{simulated ? "Simulated traffic" : "Real traffic"}</dd></div>
      <div><dt>Packets per second</dt><dd>{number(stats.packets_per_sec)}</dd></div>
      <div><dt>Data per second</dt><dd>{bytes(stats.bytes_per_sec)}</dd></div>
      <div><dt>Packets checked</dt><dd>{number(stats.total)}</dd></div>
      <div className="is-suspicious"><dt>Suspicious</dt><dd>{number(stats.suspicious)}</dd></div>
      <div className="is-malicious"><dt>Malicious</dt><dd>{number(stats.malicious)}</dd></div>
      <div><dt>Running for</dt><dd>{duration(stats.uptime)}</dd></div>
    </dl>
  );
}

/** The answer to "am I all right?" in one sentence. */
function Headline({ alerts, open, running }) {
  const rank = (a) => (a.severity === "malicious" ? 1000 : 0) + a.score;
  const worst = alerts.filter((a) => !a.acknowledged).reduce((w, a) => (!w || rank(a) > rank(w) ? a : w), null);
  const text = !running ? "Not watching right now"
    : !open ? "All quiet"
    : `${open} ${open === 1 ? "alert needs" : "alerts need"} a look`;
  const Icon = open ? ShieldAlert : ShieldCheck;
  return (
    <div className={`headline ${open ? `s-${worst.severity}` : ""}`}>
      <Icon size={30} />
      <div><h2>{text}</h2>
        <p>{open ? `Most serious: ${worst.type} at ${time(worst.ts)}` : running ? "No suspicious traffic is waiting for you." : "Press Start to continue."}</p></div>
    </div>
  );
}

function Traffic({ initial, packets, categories, running, mode }) {
  const [text, setText] = useState(initial);
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [frozen, setFrozen] = useState(null);
  const [selected, setSelected] = useState(null);

  useEffect(() => { setFrozen(null); setSelected(null); }, [mode]);

  const source = frozen ?? packets;
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase();
    return source.filter((p) =>
      (!category || p.category === category) &&
      (!severity || (severity === "flagged" ? p.severity !== "info" : p.severity === severity)) &&
      (!q || [p.src_ip, p.dst_ip, p.src_name, p.dst_name, p.src_port, p.dst_port, p.protocol, p.service, p.info, p.attack_type]
        .some((v) => v != null && String(v).toLowerCase().includes(q)))
    ).slice(0, 200);
  }, [source, text, category, severity]);

  const pick = (p) => {
    setFrozen((f) => f ?? packets);               // hold still while a packet is being read
    setSelected((s) => (s?.id === p.id ? null : p));
  };
  const filtered = text || category || severity;

  return (
    <section className="traffic">
      <div className="filters">
        <div className="search"><Search size={15} />
          <input type="search" aria-label="Search packets" placeholder="Address, name, port or service" value={text} onChange={(e) => setText(e.target.value)} /></div>
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option><option value="flagged">Suspicious and malicious</option>
          <option value="malicious">Malicious only</option><option value="info">Normal only</option>
        </select>
        <select aria-label="Category" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {Object.entries(categories).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <button onClick={() => { setFrozen(frozen ? null : packets); setSelected(null); }}>
          {frozen ? <><Play size={15} />Resume list</> : <><Pause size={15} />Pause list</>}
        </button>
      </div>
      {selected && <Details p={selected} categories={categories} onClose={() => setSelected(null)} />}
      <div className="table" tabIndex={0} aria-label="Packets">
        {rows.length ? (
          <table>
            <thead><tr><th>Time</th><th>From</th><th>To</th><th>Protocol</th><th>Service</th><th>Details</th><th className="r">Size</th></tr></thead>
            <tbody>{rows.map((p) => <Row key={p.id} p={p} selected={selected?.id === p.id} onPick={pick} />)}</tbody>
          </table>
        ) : (
          <p className="empty">{filtered ? "No recent packets match these filters." : running ? "Waiting for the first packets." : "Press Start to see packets."}</p>
        )}
      </div>
    </section>
  );
}

const Row = memo(function Row({ p, selected, onPick }) {
  return (
    <tr className={`s-${p.severity} ${selected ? "selected" : ""}`} onClick={() => onPick(p)}>
      <td className="mono"><button className="plain" aria-label={`Details of packet at ${time(p.ts)}`}>{time(p.ts)}</button></td>
      <td><Address ip={p.src_ip} port={p.src_port} name={p.src_name} /></td>
      <td><Address ip={p.dst_ip} port={p.dst_port} name={p.dst_name} /></td>
      <td>{p.protocol}</td>
      <td className="clip">{p.service}</td>
      <td className="clip wide">{p.attack_type ? <b className="tag">{p.attack_type}</b> : p.info}</td>
      <td className="r mono">{number(p.size)}</td>
    </tr>
  );
}, (a, b) => a.p === b.p && a.selected === b.selected);

const Address = ({ ip, port, name }) => (
  <span className="address" title={name || undefined}>
    <span className="mono">{ip}{port != null && <i>:{port}</i>}</span>
    {name && <small>{name}</small>}
  </span>
);

function Details({ p, categories, onClose }) {
  const facts = [
    ["Time", new Date(p.ts * 1000).toLocaleString("en-GB")], ["Severity", SEVERITY[p.severity]], ["Attack", p.attack_type],
    ["From", p.src_ip], ["From name", p.src_name], ["From port", p.src_port], ["From device", p.src_mac],
    ["To", p.dst_ip], ["To name", p.dst_name], ["To port", p.dst_port], ["To device", p.dst_mac],
    ["Protocol", p.protocol], ["Carried by", p.transport !== p.protocol ? p.transport : null], ["TCP flags", p.flags], ["TTL", p.ttl],
    ["Size", `${number(p.size)} bytes`], ["Service", p.service], ["Category", categories[p.category]], ["Contents", p.info],
  ].filter(([, v]) => v != null && v !== "");
  return (
    <div className="details">
      <button className="icon" aria-label="Close details" onClick={onClose}><X size={16} /></button>
      <dl>{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd className="mono">{v}</dd></div>)}</dl>
    </div>
  );
}

const acknowledge = (id) => api(`/alerts/${id}/acknowledge`, "PATCH").catch(() => {});

function AlertList({ alerts, onShow, empty = "No threats found so far." }) {
  if (!alerts.length) return <p className="empty">{empty}</p>;
  return (
    <ul className="alerts">
      {alerts.map((a) => (
        <li key={a.id} className={`s-${a.severity} ${a.acknowledged ? "done" : ""}`}>
          <div className="head">
            <strong>{a.type}</strong><span className="sev">{SEVERITY[a.severity]}</span>
            <time>{time(a.ts)}</time>
          </div>
          <p>{a.description}</p>
          <div className="foot">
            <span>{number(a.count)} {a.count === 1 ? "packet" : "packets"}, risk {a.score} of 100</span>
            {(a.src_ip || a.dst_ip) && <button className="icon" data-tip="Show packets" aria-label={`Show packets of ${a.type}`}
              onClick={() => onShow(a.src_ip || a.dst_ip)}><Search size={15} /></button>}
            {a.acknowledged ? <span className="acked"><Check size={14} />Acknowledged</span>
              : <button onClick={() => acknowledge(a.id)}>Acknowledge</button>}
          </div>
        </li>
      ))}
    </ul>
  );
}

function Alerts({ alerts, open, onShow }) {
  const [show, setShow] = useState("all");
  const list = alerts.filter((a) => show === "all" || (show === "open" ? !a.acknowledged : a.severity === show));
  return (
    <section className="all-alerts">
      <div className="filters">
        <select aria-label="Show alerts" value={show} onChange={(e) => setShow(e.target.value)}>
          <option value="all">All alerts</option><option value="open">Not acknowledged</option>
          <option value="malicious">Malicious only</option><option value="suspicious">Suspicious only</option>
        </select>
        <button disabled={!open} onClick={() => api("/alerts/acknowledge-all", "POST").catch(() => {})}><Check size={15} />Acknowledge all</button>
        <span className="hint">{open} of {alerts.length} not acknowledged</span>
      </div>
      <AlertList alerts={list} onShow={onShow} empty={alerts.length ? "No alerts match this filter." : undefined} />
    </section>
  );
}

function Analytics({ stats, history, alerts, mode }) {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 15000);
    return () => clearInterval(t);
  }, []);
  const hour = useFetched(`/analytics/timeline?hours=1&mode=${mode}`, [], [tick]);
  const now = Math.floor(Date.now() / 60000) * 60;
  const byMinute = new Map(hour.map((m) => [m.ts, m]));
  const minutes = Array.from({ length: 60 }, (_, i) => {
    const ts = now - (59 - i) * 60;
    return byMinute.get(ts) ?? { ts, info: 0, suspicious: 0, malicious: 0 };
  });
  const attacks = Object.entries(alerts.reduce((acc, a) => {
    const row = (acc[a.type] ??= { count: 0, className: "fill c-suspicious" });
    row.count += 1;
    if (a.severity === "malicious") row.className = "fill c-malicious";
    return acc;
  }, {})).map(([name, r]) => ({ name, ...r })).sort((a, b) => b.count - a.count);

  return (
    <div className="analytics">
      <section className="wide">
        <div className="head"><h2>Packets per minute, last hour</h2><Legend series={SERIES} /></div>
        <TimeBars points={minutes} slots={60} series={SERIES} height={150} timeLabel={minute} label="Packets per minute over the last hour, by severity" />
      </section>
      <section className="wide">
        <h2>Data per second, last two minutes</h2>
        <TimeBars points={history} slots={120} height={110} timeLabel={time} format={bytes}
          series={[{ key: "bytes", name: "Data", className: "c-data" }]} label="Data per second over the last two minutes" />
      </section>
      <section><h2>Protocols, by packets</h2><RankBars rows={stats.protocols} empty="No packets yet." /></section>
      <section><h2>Busiest senders, by packets</h2>
        <RankBars empty="No packets yet." rows={stats.talkers.map((t) => ({ name: t.ip, note: t.name, title: t.name, count: t.count, mono: true }))} /></section>
      <section><h2>Attacks, by alerts</h2><RankBars rows={attacks} empty="No threats found so far." /></section>
    </div>
  );
}
