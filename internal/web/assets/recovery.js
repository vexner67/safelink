// A short code locates a password-encrypted link. Neither secret enters API requests.
import { parseLink } from './crypto.js';
const alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const fail = (code) => Object.assign(new Error(code), { code });
function encode(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');
}
function decode(capsule) {
  if (typeof capsule !== 'string' || !/^1\.[A-Za-z0-9_-]{204}$/.test(capsule))
    throw fail('recovery_failed');
  return Uint8Array.from(atob(capsule.slice(2).replaceAll('-', '+').replaceAll('_', '/')), (c) =>
    c.charCodeAt(0),
  );
}
export function normalizeCode(value) {
  const code = value.replace(/[\s-]/g, '').toUpperCase();
  if (code.length !== 10 || [...code].some((c) => !alphabet.includes(c)))
    throw fail('invalid_code');
  return code;
}
export async function codeID(value) {
  const code = normalizeCode(value);
  const hash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', encoder.encode('safelink/code/v1/' + code)),
  );
  return encode(hash.slice(0, 24));
}
async function wrappingKey(password, salt, code) {
  if (!password || Array.from(password).length > 32 || /[\p{Cs}]/u.test(password))
    throw fail('recovery_failed');
  const bytes = encoder.encode(password);
  try {
    const material = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: new Uint8Array([...salt, ...encoder.encode('safelink/recovery/v1/' + code)]),
        iterations: 600000,
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    bytes.fill(0);
  }
}
export async function createRecovery(fragment, password) {
  const link = parseLink(fragment);
  link.bytes.fill(0);
  if (!link.protected) throw fail('recovery_failed');
  const code = [...crypto.getRandomValues(new Uint8Array(10))]
    .map((n) => alphabet[n & 31])
    .join('');
  const id = await codeID(code);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await wrappingKey(password, salt, code);
  const plaintext = encoder.encode(fragment);
  try {
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: encoder.encode('safelink/recovery/v1/' + id) },
        key,
        plaintext,
      ),
    );
    return {
      code: code.slice(0, 5) + '-' + code.slice(5),
      id,
      capsule: '1.' + encode(new Uint8Array([...salt, ...iv, ...encrypted])),
    };
  } finally {
    plaintext.fill(0);
  }
}
export async function openRecovery(value, password, capsule) {
  const code = normalizeCode(value);
  const id = await codeID(code);
  const bytes = decode(capsule);
  let plaintext;
  try {
    const key = await wrappingKey(password, bytes.slice(0, 16), code);
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: bytes.slice(16, 28),
          additionalData: encoder.encode('safelink/recovery/v1/' + id),
        },
        key,
        bytes.slice(28),
      ),
    );
    const fragment = decoder.decode(plaintext);
    const link = parseLink(fragment);
    link.bytes.fill(0);
    if (!link.protected) throw fail('recovery_failed');
    return { id, fragment };
  } catch {
    throw fail('recovery_failed');
  } finally {
    plaintext?.fill(0);
    bytes.fill(0);
  }
}
