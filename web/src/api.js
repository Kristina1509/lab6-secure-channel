import { keycloak } from './keycloak';

export const API_URL = 'http://localhost:8000';

let entries = [];
let nextId = 0;
const listeners = new Set();
const emit = () => listeners.forEach((fn) => fn([...entries]));

export const subscribe = (fn) => {
  listeners.add(fn);
  fn([...entries]);
  return () => listeners.delete(fn);
};

export const updateEntry = (id, patch) => {
  entries = entries.map((e) => (e.id === id ? { ...e, ...patch } : e));
  emit();
};

const maskHeaders = (h) =>
  Object.fromEntries(
    Object.entries(h).map(([k, v]) =>
      [k, k.toLowerCase() === 'authorization' ? 'Bearer [приховано]' : v]));

export async function apiFetch(path, { method = 'GET', headers = {}, body, meta } = {}) {
  await keycloak.updateToken(30).catch(() => keycloak.login());
  const reqHeaders = { ...headers, Authorization: `Bearer ${keycloak.token}` };
  if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';

  const entry = {
    id: ++nextId,
    time: new Date().toLocaleTimeString(),
    request: { method, url: API_URL + path, headers: maskHeaders(reqHeaders), body },
    response: null,
    ...meta,
  };
  const t0 = performance.now();
  try {
    const res = await fetch(API_URL + path, {
      method,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    entry.response = {
      status: res.status,
      durationMs: Math.round(performance.now() - t0),
      headers: Object.fromEntries(res.headers.entries()),
      body: text,
    };
    entries = [...entries, entry];
    emit();
    return { status: res.status, headers: res.headers, text, entryId: entry.id };
  } catch (err) {
    entry.response = { status: 0, durationMs: Math.round(performance.now() - t0), error: String(err) };
    entries = [...entries, entry];
    emit();
    throw err;
  }
}