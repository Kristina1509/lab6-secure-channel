import { apiFetch, updateEntry } from './api';
import { aesDecrypt, aesEncrypt, generateAesKey, rsaEncrypt, sha256 } from './crypto';

let session = null;

async function openSession() {
  const r = await apiFetch('/api/crypto-keys/random-rsa-public-key');
  if (r.status !== 200) throw new Error(`Не вдалося отримати публічний ключ: ${r.status}`);
  const rsaId = r.headers.get('x-rsa-id');
  const publicKey = r.text;

  const aesKey = generateAesKey();
  const sessionId = crypto.randomUUID();
  const payload = JSON.stringify({ session_id: sessionId, key: aesKey.key, iv: aesKey.iv });

  const init = await apiFetch('/api/secure-channel/init', {
    method: 'POST',
    headers: { 'x-rsa-id': rsaId },
    body: { data: await rsaEncrypt(publicKey, payload) },
  });
  if (init.status !== 200) throw new Error(`Не вдалося створити сесію: ${init.status}`);
  session = { sessionId, aesKey };
}

async function post(text) {
  return apiFetch('/api/secure-channel/message', {
    method: 'POST',
    headers: { 'x-session-id': session.sessionId },
    body: { data: await aesEncrypt(session.aesKey, text), hash: await sha256(text) },
    meta: { plainText: text },
  });
}

export async function sendMessage(text) {
  if (!session) await openSession();
  let res = await post(text);
  if (res.status === 440) {      // сесія прострочена: нова сесія і повторна відправка
    await openSession();
    res = await post(text);
  }
  if (res.status !== 200) throw new Error(`Помилка сервера: ${res.status}`);

  const body = JSON.parse(res.text);
  const answer = await aesDecrypt(session.aesKey, body.data);
  if ((await sha256(answer)) !== body.hash) throw new Error('Хеш відповіді не співпадає');
  updateEntry(res.entryId, { decryptedAnswer: answer });
  return { answer, sessionId: session.sessionId };
}

export async function loadSessions() {
  const r = await apiFetch('/api/sessions');
  if (r.status !== 200) throw new Error(`Помилка: ${r.status}`);
  return JSON.parse(r.text);
}