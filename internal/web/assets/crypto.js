// Browser-only authenticated encryption. Keys and passwords never enter API requests.
export const ENCRYPTION = 'e2ee_aes_256_gcm_v1';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const magic = encoder.encode('SLENC001');
const wrapAAD = encoder.encode('safelink/key/v1');
const iterations = 600000;
export const MAX_FILES = 10;
export const MAX_TOTAL_SIZE = 100 * 1024 * 1024;
const maxMetadata = 8192;
const ciphertextOverhead = 16384;

function failure(code) {
  return Object.assign(new Error(code), { code });
}
function subtle() {
  if (!globalThis.crypto?.subtle) throw failure('crypto_unavailable');
  return crypto.subtle;
}
function encode(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');
}
function decode(value, length) {
  if (value.length !== Math.ceil((length * 4) / 3) || !/^[A-Za-z0-9_-]+$/.test(value))
    throw failure('invalid_link');
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) =>
    c.charCodeAt(0),
  );
  if (bytes.length !== length || encode(bytes) !== value) throw failure('invalid_link');
  return bytes;
}
function validName(name) {
  return (
    typeof name === 'string' &&
    name.length > 0 &&
    name !== '.' &&
    name !== '..' &&
    name.trim() === name &&
    encoder.encode(name).length <= 240 &&
    !/[\/\\:\p{Cc}\p{Cf}\p{Cs}]/u.test(name)
  );
}
export function parseLink(fragment) {
  const params = new URLSearchParams(fragment.replace(/^#/, ''));
  if (params.get('v') !== '1' || [...params].length !== 2 || params.getAll('v').length !== 1)
    throw failure('invalid_link');
  if (params.has('k')) return { protected: false, bytes: decode(params.get('k'), 32) };
  if (params.has('p')) return { protected: true, bytes: decode(params.get('p'), 76) };
  throw failure('invalid_link');
}
async function passwordKey(password, salt) {
  if (
    typeof password !== 'string' ||
    !password ||
    Array.from(password).length > 32 ||
    /[\p{Cs}]/u.test(password)
  )
    throw failure('access_denied');
  const encoded = encoder.encode(password);
  try {
    const material = await subtle().importKey('raw', encoded, 'PBKDF2', false, ['deriveKey']);
    return await subtle().deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    encoded.fill(0);
  }
}
export async function encryptFile(file, password = '') {
  return encryptFiles([file], password);
}
export async function encryptFiles(files, password = '', maxSize = MAX_TOTAL_SIZE) {
  if (!Array.isArray(files) || files.length < 1 || files.length > MAX_FILES)
    throw failure('invalid_input');
  if (
    files.some((file) => !validName(file.name) || !Number.isSafeInteger(file.size) || file.size < 0)
  )
    throw failure('invalid_input');
  const total = files.reduce((sum, file) => sum + file.size, 0);
  if (!Number.isSafeInteger(total) || total > Math.min(maxSize, MAX_TOTAL_SIZE))
    throw failure('file_too_large');
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  let plain;
  try {
    const key = await subtle().importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
    let fragment;
    if (password) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const wrappingKey = await passwordKey(password, salt);
      const wrapped = new Uint8Array(
        await subtle().encrypt(
          { name: 'AES-GCM', iv, additionalData: wrapAAD, tagLength: 128 },
          wrappingKey,
          rawKey,
        ),
      );
      fragment = '#v=1&p=' + encode(new Uint8Array([...salt, ...iv, ...wrapped]));
    } else fragment = '#v=1&k=' + encode(rawKey);
    const entries = files.map(({ name, size }) => ({ name, size }));
    const metadata = encoder.encode(
      JSON.stringify(files.length === 1 ? entries[0] : { files: entries }),
    );
    if (metadata.length > maxMetadata) throw failure('invalid_input');
    plain = new Uint8Array(4 + metadata.length + total);
    new DataView(plain.buffer).setUint32(0, metadata.length);
    plain.set(metadata, 4);
    let offset = 4 + metadata.length;
    for (const file of files) {
      const original = new Uint8Array(await file.arrayBuffer());
      try {
        if (original.length !== file.size) throw failure('invalid_input');
        plain.set(original, offset);
        offset += original.length;
      } finally {
        original.fill(0);
      }
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await subtle().encrypt(
      { name: 'AES-GCM', iv, additionalData: magic, tagLength: 128 },
      key,
      plain,
    );
    return {
      body: new Blob([magic, iv, encrypted], { type: 'application/octet-stream' }),
      fragment,
    };
  } finally {
    rawKey.fill(0);
    plain?.fill(0);
  }
}
export async function decryptFile(body, fragment, password = '', maxSize = MAX_TOTAL_SIZE) {
  const link = parseLink(fragment);
  let rawKey, plain;
  try {
    if (link.protected) {
      const salt = link.bytes.slice(0, 16),
        iv = link.bytes.slice(16, 28);
      const wrappingKey = await passwordKey(password, salt);
      try {
        rawKey = new Uint8Array(
          await subtle().decrypt(
            { name: 'AES-GCM', iv, additionalData: wrapAAD, tagLength: 128 },
            wrappingKey,
            link.bytes.slice(28),
          ),
        );
      } catch {
        throw failure('access_denied');
      }
    } else rawKey = link.bytes;
    if (body.size < 40 || body.size > maxSize + ciphertextOverhead)
      throw failure('decryption_failed');
    const bytes = new Uint8Array(await body.arrayBuffer());
    if (!magic.every((v, i) => bytes[i] === v)) throw failure('decryption_failed');
    const key = await subtle().importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    try {
      plain = new Uint8Array(
        await subtle().decrypt(
          { name: 'AES-GCM', iv: bytes.slice(8, 20), additionalData: magic, tagLength: 128 },
          key,
          bytes.slice(20),
        ),
      );
    } catch {
      throw failure('decryption_failed');
    }
    if (plain.length < 4) throw failure('decryption_failed');
    const length = new DataView(plain.buffer).getUint32(0);
    if (length < 1 || length > maxMetadata || length > plain.length - 4)
      throw failure('decryption_failed');
    let metadata;
    try {
      metadata = JSON.parse(decoder.decode(plain.subarray(4, 4 + length)));
    } catch {
      throw failure('decryption_failed');
    }
    if (!metadata || typeof metadata !== 'object') throw failure('decryption_failed');
    const entries = Object.hasOwn(metadata, 'files') ? metadata.files : [metadata];
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_FILES)
      throw failure('decryption_failed');
    let total = 0;
    for (const entry of entries) {
      if (!entry || !validName(entry.name) || !Number.isSafeInteger(entry.size) || entry.size < 0)
        throw failure('decryption_failed');
      total += entry.size;
      if (!Number.isSafeInteger(total) || total > Math.min(maxSize, MAX_TOTAL_SIZE))
        throw failure('decryption_failed');
    }
    if (total !== plain.length - 4 - length) throw failure('decryption_failed');
    let offset = 4 + length;
    const files = entries.map(({ name, size }) => {
      const body = new Blob([plain.subarray(offset, offset + size)]);
      offset += size;
      return { name, size, body };
    });
    return files.length === 1 ? files[0] : { files, size: total };
  } finally {
    rawKey?.fill(0);
    link.bytes.fill(0);
    plain?.fill(0);
  }
}
