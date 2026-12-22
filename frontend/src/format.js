export const number = (n) => (n ?? 0).toLocaleString("en");

export function bytes(n) {
  if (n < 1000) return `${Math.round(n || 0)} B`;
  if (n < 1e6) return `${(n / 1e3).toFixed(1)} KB`;
  if (n < 1e9) return `${(n / 1e6).toFixed(1)} MB`;
  return `${(n / 1e9).toFixed(2)} GB`;
}

export const time = (ts) => new Date(ts * 1000).toLocaleTimeString("en-GB");
export const minute = (ts) => time(ts).slice(0, 5);

export function duration(s) {
  s = Math.floor(s || 0);
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return h ? `${h}h ${m}m` : m ? `${m}m ${s % 60}s` : `${s}s`;
}

export const SEVERITY = { info: "Normal", suspicious: "Suspicious", malicious: "Malicious" };
