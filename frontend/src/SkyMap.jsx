import { useEffect, useRef } from "react";

const DEVICES = 12, SERVICES = 18;      // places on the inner and outer ring
const FORGET = 45, GLOW = 6, FLAGGED = 12, TRAVEL = 0.9;   // seconds
const MAX_SPARKS = 160;
const still = matchMedia("(prefers-reduced-motion: reduce)");

/**
 * Who is talking to whom. Devices on this network sit inside, everything on the
 * internet outside, and each packet travels along the line between the two.
 */
export function SkyMap({ packets, running, onPick }) {
  const canvas = useRef(null);
  const sky = useRef(null);
  sky.current ??= { nodes: new Map(), links: new Map(), sparks: [], last: 0, hover: null, flood: new Map() };
  const live = useRef(running);
  live.current = running;

  useEffect(() => { receive(sky.current, packets, performance.now() / 1000); }, [packets]);

  useEffect(() => {
    const el = canvas.current, ctx = el.getContext("2d");
    const css = getComputedStyle(el);
    const ink = Object.fromEntries(["mode", "text", "dim", "line", "ground", "suspicious", "malicious"].map((k) => [k, css.getPropertyValue(`--${k}`).trim()]));
    const font = css.fontFamily;
    let frame, before = performance.now() / 1000;
    const draw = () => {
      const now = performance.now() / 1000, box = el.getBoundingClientRect(), dpr = devicePixelRatio || 1;
      if (el.width !== Math.round(box.width * dpr) || el.height !== Math.round(box.height * dpr)) {
        el.width = Math.round(box.width * dpr);
        el.height = Math.round(box.height * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (!live.current) shift(sky.current, now - before);        // stopped: hold the picture still
      before = now;
      paint(ctx, sky.current, box.width, box.height, now, ink, font);
      frame = requestAnimationFrame(draw);
    };
    draw();
    return () => cancelAnimationFrame(frame);
  }, []);

  const find = (e) => {
    const box = canvas.current.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
    let best = null, near = 26;
    for (const n of sky.current.nodes.values()) {
      const d = Math.hypot(n.x - x, n.y - y);
      if (d < near) [best, near] = [n, d];
    }
    return best;
  };

  return (
    <div className="map">
      <canvas ref={canvas} role="img"
        aria-label="Map of devices on this network and the services they are talking to. The Traffic view lists the same packets."
        onPointerMove={(e) => { const n = find(e); sky.current.hover = n?.key ?? null; e.currentTarget.style.cursor = n ? "pointer" : ""; }}
        onPointerLeave={() => { sky.current.hover = null; }}
        onClick={(e) => { const n = find(e); if (n?.search) onPick(n.search); }} />
      {!packets.length && <p className="empty">{running ? "Waiting for the first packets." : "Press Start to see who is talking to whom."}</p>}
      <div className="key"><span><i />Your network</span><span><i className="out" />Internet</span><span><i className="bad" />Causing alerts</span></div>
    </div>
  );
}

function receive(sky, packets, now) {
  if (!packets.length || packets[0].id < sky.last) {              // cleared
    sky.nodes.clear(); sky.links.clear(); sky.sparks = []; sky.last = 0;
  }
  const first = sky.last === 0;
  const fresh = [];
  for (const p of packets) {
    if (p.id <= sky.last || fresh.length >= 300) break;
    fresh.push(p);
  }
  if (!fresh.length) return;
  sky.last = fresh[0].id;
  for (const p of fresh.reverse()) {
    if (p.src_local == null || p.dst_local == null || p.src_ip === p.dst_ip) continue;
    // A flood with forged senders would push every real service off the map.
    if (p.attack_type === "SYN Flood") sky.flood.set(p.src_ip, now);
    for (const [ip, at] of sky.flood) if (now - at > FLAGGED) sky.flood.delete(ip);
    const crowd = p.attack_type === "SYN Flood" && sky.flood.size > 3;
    const a = node(sky, p.src_ip, p.src_local, p.src_name, p.service, now, crowd);
    const b = node(sky, p.dst_ip, p.dst_local, p.dst_name, p.service, now);
    if (!a || !b || a === b) continue;
    const key = a.key < b.key ? `${a.key}|${b.key}` : `${b.key}|${a.key}`;
    const link = sky.links.get(key) ?? { a: a.key, b: b.key, bad: null, badAt: -1e9 };
    link.at = now;
    if (p.severity !== "info") {
      for (const thing of [link, a]) {
        const worse = p.severity === "malicious" || now - thing.badAt > FLAGGED;
        if (worse) { thing.bad = p.severity; thing.why = p.attack_type; }
        thing.badAt = now;
      }
    }
    sky.links.set(key, link);
    if (!first && !still.matches && sky.sparks.length < MAX_SPARKS) {
      sky.sparks.push({ from: a.key, to: b.key, at: now + Math.random() * 0.12, bad: p.severity === "info" ? null : p.severity });
    }
  }
}

function node(sky, ip, local, name, service, now, crowd = false) {
  const label = !local && name ? service || name : ip;
  const ring = local ? "in" : "out", key = `${ring}:${crowd ? "rest" : label}`;
  let n = sky.nodes.get(key);
  if (!n) {
    const slot = crowd ? (local ? DEVICES : SERVICES) - 1 : freeSlot(sky, ring, now);
    if (slot === null) {                                          // full: share one place
      const rest = sky.nodes.get(`${ring}:rest`);
      if (rest) { rest.at = now; return rest; }
      return null;
    }
    const last = slot === (local ? DEVICES : SERVICES) - 1;       // keep the final place for the rest
    n = last ? { key: `${ring}:rest`, label: local ? "Other devices" : "Other addresses", search: null }
             : { key, label, search: !local && name ? service || name : ip };
    n = { ...n, ring, slot, born: now, bad: null, badAt: -1e9 };
    sky.nodes.set(n.key, n);
  }
  n.at = now;
  return n;
}

function freeSlot(sky, ring, now) {
  const used = new Map([...sky.nodes.values()].filter((n) => n.ring === ring).map((n) => [n.slot, n]));
  const size = ring === "in" ? DEVICES : SERVICES;
  for (let i = 0; i < size; i++) if (!used.has(i)) return i;
  const idle = [...used.values()].filter((n) => now - n.at > 10 && now - n.badAt > FLAGGED).sort((a, b) => a.at - b.at)[0];
  if (!idle || idle.key.endsWith(":rest")) return null;
  sky.nodes.delete(idle.key);
  return idle.slot;
}

function shift(sky, dt) {
  for (const n of sky.nodes.values()) { n.at += dt; n.badAt += dt; n.born += dt; }
  for (const l of sky.links.values()) { l.at += dt; l.badAt += dt; }
  for (const s of sky.sparks) s.at += dt;
}

function place(n, w, h) {
  const inside = n.ring === "in", size = inside ? DEVICES : SERVICES;
  // Stepping round the ring by 5 or 7 places keeps early arrivals far apart.
  const at = (n.slot * (inside ? 5 : 7)) % size;
  const angle = (at / size) * Math.PI * 2 - Math.PI / 2 + (inside ? 0.13 : 0);
  const stagger = inside ? (at % 2 ? 0.5 : 1) : 1;
  n.x = w / 2 + Math.cos(angle) * Math.min(w * 0.42, w / 2 - 58) * (inside ? 0.52 * stagger : 1);
  n.y = h / 2 - 12 + Math.sin(angle) * (h / 2 - 36) * (inside ? 0.56 * stagger : 1);
}

function paint(ctx, sky, w, h, now, ink, font) {
  ctx.clearRect(0, 0, w, h);
  for (const [k, n] of sky.nodes) {
    if (now - n.at > FORGET) sky.nodes.delete(k);
    else place(n, w, h);
  }
  const small = w < 600;
  const near = new Set(sky.hover ? [sky.hover] : []);
  ctx.lineCap = "round";
  for (const [k, l] of sky.links) {
    const a = sky.nodes.get(l.a), b = sky.nodes.get(l.b);
    if (!a || !b) { sky.links.delete(k); continue; }
    const mine = l.a === sky.hover || l.b === sky.hover;
    if (mine) near.add(l.a).add(l.b);
    const bad = now - l.badAt < FLAGGED;
    const warm = Math.max(0, 1 - (now - l.at) / GLOW);
    ctx.globalAlpha = sky.hover && !mine ? 0.06 : bad ? 0.85 : mine ? 0.8 : 0.16 + warm * 0.3;
    ctx.strokeStyle = bad ? ink[l.bad] : ink.dim;
    ctx.lineWidth = bad ? 1.8 : 1;
    ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
  }

  sky.sparks = sky.sparks.filter((s) => now - s.at < TRAVEL && sky.nodes.has(s.from) && sky.nodes.has(s.to));
  for (const s of sky.sparks) {
    const t = (now - s.at) / TRAVEL;
    if (t < 0) continue;
    const a = sky.nodes.get(s.from), b = sky.nodes.get(s.to), e = t * t * (3 - 2 * t);
    ctx.globalAlpha = (sky.hover && s.from !== sky.hover && s.to !== sky.hover ? 0.1 : 1) * Math.min(1, 6 * t, 6 * (1 - t));
    ctx.fillStyle = s.bad ? ink[s.bad] : ink.text;
    ctx.beginPath(); ctx.arc(a.x + (b.x - a.x) * e, a.y + (b.y - a.y) * e, s.bad ? 2.8 : 1.9, 0, 7); ctx.fill();
  }

  ctx.textAlign = "center";
  ctx.lineJoin = "round";
  for (const n of sky.nodes.values()) {
    const bad = now - n.badAt < FLAGGED, warm = Math.max(0, 1 - (now - n.at) / GLOW);
    const fade = Math.min(1, (now - n.born) * 3, (FORGET - (now - n.at)) / 8);
    const color = bad ? ink[n.bad] : n.ring === "in" ? ink.mode : ink.dim;
    const r = (n.ring === "in" ? 6 : 4.5) + warm * 1.5;
    const dim = sky.hover && !near.has(n.key) ? 0.2 : 1;
    ctx.fillStyle = color;
    ctx.globalAlpha = fade * dim * (bad ? 0.28 : 0.16 * warm);
    ctx.beginPath(); ctx.arc(n.x, n.y, r * (bad ? 3 : 2.3), 0, 7); ctx.fill();
    ctx.globalAlpha = fade * dim;
    ctx.beginPath();
    if (bad) { ctx.moveTo(n.x, n.y - 9); ctx.lineTo(n.x + 9, n.y); ctx.lineTo(n.x, n.y + 9); ctx.lineTo(n.x - 9, n.y); }
    else ctx.arc(n.x, n.y, r, 0, 7);
    ctx.fill();
    const most = small ? 13 : 19;
    let label = n.label;
    if (small && n.ring === "in" && !near.has(n.key)) label = label.replace(/^\d+\.\d+\.\d+(?=\.\d+$)/, "");  // .24
    if (label.length > most && !near.has(n.key)) label = label.slice(0, most - 1) + "…";
    text(ctx, label, n.x, n.y + 23, bad || near.has(n.key) ? ink.text : ink.dim, `${bad ? 650 : 450} 12.5px ${font}`, ink.ground);
    if (bad) text(ctx, n.why, n.x, n.y + 38, color, `650 12.5px ${font}`, ink.ground);
  }
  ctx.globalAlpha = 1;
}

/** Text with a background-coloured edge, so lines never cut through it. */
function text(ctx, value, x, y, color, font, edge) {
  ctx.font = font;
  ctx.strokeStyle = edge; ctx.lineWidth = 4; ctx.strokeText(value, x, y);
  ctx.fillStyle = color; ctx.fillText(value, x, y);
}
