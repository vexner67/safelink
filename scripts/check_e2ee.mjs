import assert from 'node:assert/strict';
import { ENCRYPTION, encryptFile, decryptFile } from '../internal/web/assets/crypto.js';
const args = process.argv.slice(2);
if (args.length !== 2 || args[0] !== '--url')
  throw new Error('Usage: node scripts/check_e2ee.mjs --url http://127.0.0.1:8787');
const base = new URL(args[1]);
if (
  base.username ||
  base.password ||
  base.search ||
  base.hash ||
  base.pathname !== '/' ||
  (base.protocol !== 'https:' &&
    !(base.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)))
)
  throw new Error('Expected an HTTPS or loopback origin');
async function request(path, options = {}) {
  const response = await fetch(new URL(path, base), {
    signal: AbortSignal.timeout(30000),
    redirect: 'error',
    ...options,
  });
  assert.ok(response.ok, `HTTP ${response.status}`);
  return response;
}
assert.equal((await request('/readyz')).status, 200);
const config = await (await request('/api/v1/config')).json();
assert.equal(config.encryption, ENCRYPTION);
assert.equal('antivirus_enabled' in config, false);
for (const password of ['', 'проверка 123']) {
  const original = new File(['safelink E2EE smoke test\0\n'], 'проверка.txt');
  const encrypted = await encryptFile(original, password);
  const created = await (
    await request('/api/v1/files', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Safelink-Encryption': ENCRYPTION,
        'X-Expires-In': '3600',
      },
      body: encrypted.body,
    })
  ).json();
  const path = '/api/v1/files/' + created.file.id;
  try {
    assert.equal(created.file.name, '');
    assert.equal(created.share_url.includes('#'), false);
    const downloaded = await (await request(path + '/download')).blob();
    assert.deepEqual(
      Buffer.from(await downloaded.arrayBuffer()),
      Buffer.from(await encrypted.body.arrayBuffer()),
    );
    const plain = await decryptFile(downloaded, encrypted.fragment, password, config.max_file_size);
    assert.equal(plain.name, original.name);
    assert.deepEqual(
      Buffer.from(await plain.body.arrayBuffer()),
      Buffer.from(await original.arrayBuffer()),
    );
    const tampered = new Uint8Array(await downloaded.arrayBuffer());
    tampered[tampered.length - 1] ^= 1;
    await assert.rejects(decryptFile(new Blob([tampered]), encrypted.fragment, password), {
      code: 'decryption_failed',
    });
    if (password)
      await assert.rejects(decryptFile(downloaded, encrypted.fragment, 'wrong'), {
        code: 'access_denied',
      });
  } finally {
    await request(path, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer ' + created.delete_token },
    });
  }
  const removed = await fetch(new URL(path, base));
  assert.equal(removed.status, 404);
}
console.log(
  'E2EE verified: exact ciphertext transport, local protected/unprotected decryption, tamper rejection and deletion.',
);
