const enc = new TextEncoder();
const dec = new TextDecoder();

const toB64 = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function rsaEncrypt(publicKeyB64, text) {
  const key = await crypto.subtle.importKey(
    'spki', fromB64(publicKeyB64), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  return toB64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, enc.encode(text)));
}

export function generateAesKey() {
  return {
    key: toB64(crypto.getRandomValues(new Uint8Array(32))),
    iv: toB64(crypto.getRandomValues(new Uint8Array(16))),
  };
}

const importAes = (k, usage) =>
  crypto.subtle.importKey('raw', fromB64(k.key), { name: 'AES-CBC' }, false, [usage]);

export async function aesEncrypt(k, text) {
  const key = await importAes(k, 'encrypt');
  return toB64(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: fromB64(k.iv) }, key, enc.encode(text)));
}

export async function aesDecrypt(k, cipher) {
  const key = await importAes(k, 'decrypt');
  return dec.decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: fromB64(k.iv) }, key, fromB64(cipher)));
}

export async function sha256(text) {
  return toB64(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}