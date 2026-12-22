import { useState } from "react";
import { number } from "./format";

const W = 1000;

/**
 * Bars over time, newest on the right. `series` stacks from the baseline up,
 * so the rare, important severities go first and are never pushed out of view.
 */
export function TimeBars({ points, slots, series, height = 120, format = number, label, timeLabel }) {
  const [hover, setHover] = useState(null);
  const top = niceMax(Math.max(1, ...points.map((p) => series.reduce((s, k) => s + p[k.key], 0))));
  const step = W / slots, offset = slots - points.length;
  const active = hover !== null && points[hover - offset];

  const move = (e) => {
    const box = e.currentTarget.getBoundingClientRect();
    setHover(Math.min(slots - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * slots))));
  };

  return (
    <figure className="timebars">
      <div className="plot" style={{ height }} onPointerMove={move} onPointerLeave={() => setHover(null)}>
        <span className="tick" style={{ top: 0 }}>{format(top)}</span>
        <span className="tick" style={{ top: "50%" }}>{format(top / 2)}</span>
        <svg viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" role="img" aria-label={label}>
          {[0, 0.5].map((f) => <line key={f} className="grid" x1="0" x2={W} y1={height * f + 0.5} y2={height * f + 0.5} />)}
          {points.map((p, i) => {
            let y = height;
            return series.map((s) => {
              if (!p[s.key]) return null;
              const h = Math.max(2, (p[s.key] / top) * height);
              y -= h;
              return <rect key={s.key + p.ts} className={s.className} x={(i + offset) * step + step * 0.12}
                width={step * 0.76} y={y} height={h} opacity={hover === null || hover === i + offset ? 1 : 0.45} />;
            });
          })}
          <line className="base" x1="0" x2={W} y1={height - 0.5} y2={height - 0.5} />
        </svg>
        {active && (
          <div className={`tip ${hover > slots / 2 ? "tip-left" : ""}`} style={{ left: `${((hover + 0.5) / slots) * 100}%` }}>
            <strong>{timeLabel(active.ts)}</strong>
            {[...series].reverse().map((s) => (
              <span key={s.key}><i className={s.className} />{s.name} <b>{format(active[s.key])}</b></span>
            ))}
          </div>
        )}
      </div>
    </figure>
  );
}

export const Legend = ({ series }) => (
  <div className="legend">
    {[...series].reverse().map((s) => <span key={s.key}><i className={s.className} />{s.name}</span>)}
  </div>
);

/** Ranked horizontal bars, with the value written on every row. */
export function RankBars({ rows, empty }) {
  if (!rows.length) return <p className="empty">{empty}</p>;
  const top = Math.max(...rows.map((r) => r.count));
  return (
    <ul className="rank">
      {rows.map((r) => (
        <li key={r.name}>
          <span className={r.mono ? "mono" : ""} title={r.title}>{r.name}{r.note && <small>{r.note}</small>}</span>
          <span className="track"><span className={r.className || "fill"} style={{ width: `${(r.count / top) * 100}%` }} /></span>
          <b>{number(r.count)}</b>
        </li>
      ))}
    </ul>
  );
}

function niceMax(v) {
  const unit = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 6, 8, 10].map((m) => m * unit).find((m) => m >= v);
}
