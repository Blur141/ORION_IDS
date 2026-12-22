import { useCallback, useEffect, useReducer, useRef, useState } from "react";

const KEEP_PACKETS = 1000;
const KEEP_SECONDS = 120;

const empty = { ready: false, status: null, stats: null, history: [], packets: [], alerts: [] };

function reducer(state, { type, data }) {
  switch (type) {
    case "init":
      return {
        ready: true,
        status: data.status,
        stats: data.stats,
        history: data.history,
        packets: [...data.packets].reverse(),
        alerts: newestFirst(data.alerts),
      };
    case "traffic": {
      const changed = new Map(data.alerts.map((a) => [a.id, a]));
      const alerts = data.alerts.length
        ? newestFirst([...state.alerts.filter((a) => !changed.has(a.id)), ...data.alerts]).slice(0, 200)
        : state.alerts;
      const packets = data.packets.length
        ? [...[...data.packets].reverse(), ...state.packets].slice(0, KEEP_PACKETS)
        : state.packets;
      return { ...state, packets, alerts };
    }
    case "stats":
      return { ...state, stats: data.stats, history: [...state.history, data.point].slice(-KEEP_SECONDS) };
    case "state":
      return { ...state, status: data };
    default:
      return state;
  }
}

const newestFirst = (alerts) => [...alerts].sort((a, b) => b.id - a.id);

/** Live connection to the backend. Reconnects by itself. */
export function useOrion() {
  const [state, dispatch] = useReducer(reducer, empty);
  const [connected, setConnected] = useState(false);
  const retry = useRef(0);

  useEffect(() => {
    let ws, timer, closed = false;
    const connect = () => {
      ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
      ws.onopen = () => { retry.current = 0; setConnected(true); };
      ws.onmessage = (e) => dispatch(JSON.parse(e.data));
      ws.onclose = () => {
        if (closed) return;
        setConnected(false);
        timer = setTimeout(connect, Math.min(5000, 500 * 2 ** retry.current++));
      };
    };
    connect();
    return () => { closed = true; clearTimeout(timer); ws.close(); };
  }, []);

  return { ...state, connected };
}

/** Calls the API. Failures reject with { message, fix }. */
export async function api(path, method = "GET", body) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body && JSON.stringify(body),
    });
  } catch {
    throw { message: "ORION's backend is not answering.", fix: "Check that run.py is still running." };
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const d = data?.detail;
    throw typeof d === "object" && d?.message ? d : { message: typeof d === "string" ? d : `Request failed (${res.status}).` };
  }
  return data;
}

/** Fetches once, and again whenever a dependency changes. */
export function useFetched(path, fallback, deps = []) {
  const [data, setData] = useState(fallback);
  const load = useCallback(() => {
    let live = true;
    api(path).then((d) => live && setData(d)).catch(() => {});
    return () => { live = false; };
  }, [path]);
  useEffect(load, [load, ...deps]);
  return data;
}
