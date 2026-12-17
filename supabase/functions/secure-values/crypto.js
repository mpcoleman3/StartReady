// Encryption for full sensitive numbers. AES-256-GCM, with the key derived from a secret kept
// only in the server function's settings (never in the database). Each value is bound to its
// company, file and kind, so an encrypted value can't be moved to another file and still open.
const enc = new TextEncoder();
const dec = new TextDecoder();

export async function keyFrom(secret) {
  if (typeof secret !== 'string' || !secret.trim()) throw new Error('missing-key');
  if (secret.length < 32) throw new Error('short-key');
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode('startready'), info: enc.encode('sensitive-values-v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function seal(key, plain, bind) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(bind) }, key, enc.encode(plain)));
  const out = new Uint8Array(13 + ct.length);
  out[0] = 1; out.set(iv, 1); out.set(ct, 13);
  return out;
}

export async function unseal(key, bytes, bind) {
  if (!bytes || bytes[0] !== 1 || bytes.length < 30) throw new Error('unknown-format');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(1, 13), additionalData: enc.encode(bind) }, key, bytes.slice(13));
  return dec.decode(pt);
}

export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function fromHex(s) {
  const h = String(s || '').replace(/^\\x/, '');
  if (!/^([0-9a-f]{2})*$/i.test(h)) throw new Error('bad-hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

// What a valid number of each kind looks like. Returns the cleaned value, or null.
const RULES = {
  ssn: (v) => { const d = v.replace(/[\s-]/g, ''); return /^\d{9}$/.test(d) && !/^(000|666|9)/.test(d) && d.slice(3, 5) !== '00' && d.slice(5) !== '0000' ? d : null; },
  bank_account: (v) => { const d = v.replace(/[\s-]/g, ''); return /^\d{4,17}$/.test(d) ? d : null; },
  a_number: (v) => { const d = v.replace(/[\s-]/g, '').replace(/^a/i, ''); return /^\d{7,9}$/.test(d) ? d : null; },
  i94: (v) => { const d = v.replace(/\s/g, ''); return /^[A-Za-z0-9]{11}$/.test(d) ? d.toUpperCase() : null; },
  passport: (v) => { const d = v.replace(/\s/g, ''); return /^[A-Za-z0-9]{5,15}$/.test(d) ? d.toUpperCase() : null; },
  ein: (v) => { const d = v.replace(/[\s-]/g, ''); return /^\d{9}$/.test(d) ? d : null; },
  drivers_license: (v) => { const d = v.replace(/\s/g, ''); return /^[A-Za-z0-9*-]{4,20}$/.test(d) ? d.toUpperCase() : null; },
};
export const KINDS = Object.keys(RULES);
export function clean(kind, value) {
  const f = RULES[kind];
  if (!f || typeof value !== 'string' || value.length > 40) return null;
  return f(value.trim());
}
