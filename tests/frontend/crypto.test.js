import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encryptFile,
  encryptFiles,
  decryptFile,
  parseLink,
  MAX_TOTAL_SIZE,
} from '../../internal/web/assets/crypto.js';

for (const password of ['', 'пароль % 123']) {
  test(`browser encryption roundtrip ${password ? 'with password' : 'with key'}`, async () => {
    const payload = Buffer.from('secret binary\0file\n'.repeat(100));
    const file = new File([payload], 'секретный-файл.txt');
    const encrypted = await encryptFile(file, password);
    const bytes = Buffer.from(await encrypted.body.arrayBuffer());
    assert.equal(bytes.includes(payload), false);
    assert.equal(bytes.includes(Buffer.from(file.name)), false);
    assert.equal(parseLink(encrypted.fragment).protected, Boolean(password));
    const decrypted = await decryptFile(encrypted.body, encrypted.fragment, password);
    assert.equal(decrypted.name, file.name);
    assert.deepEqual(Buffer.from(await decrypted.body.arrayBuffer()), payload);
    if (password)
      await assert.rejects(decryptFile(encrypted.body, encrypted.fragment, 'wrong'), {
        code: 'access_denied',
      });
    for (const index of [0, 8, 20, bytes.length - 1]) {
      const tampered = Buffer.from(bytes);
      tampered[index] ^= 1;
      await assert.rejects(decryptFile(new Blob([tampered]), encrypted.fragment, password), {
        code: 'decryption_failed',
      });
    }
    await assert.rejects(
      decryptFile(new Blob([bytes.subarray(0, bytes.length - 1)]), encrypted.fragment, password),
      { code: 'decryption_failed' },
    );
    await assert.rejects(
      decryptFile(new Blob([bytes, Buffer.from([1])]), encrypted.fragment, password),
      { code: 'decryption_failed' },
    );
    await assert.rejects(decryptFile(encrypted.body, encrypted.fragment, password, 1), {
      code: 'decryption_failed',
    });
  });
}
test('empty file and independent fresh keys', async () => {
  const file = new File([], 'empty.txt');
  const first = await encryptFile(file),
    second = await encryptFile(file);
  assert.notEqual(first.fragment, second.fragment);
  const plain = await decryptFile(first.body, first.fragment);
  assert.equal(plain.size, 0);
  assert.equal(plain.body.size, 0);
  await assert.rejects(decryptFile(first.body, second.fragment), { code: 'decryption_failed' });
});
test('incomplete, duplicate and unsupported link fragments fail closed', () => {
  for (const value of [
    '',
    '#k=x',
    '#v=2&k=x',
    '#v=1&k=x',
    '#v=1&p=x',
    '#v=1&v=1',
    '#v=1&k=x&extra=y',
  ])
    assert.throws(() => parseLink(value));
});
test('unsafe filenames cannot be encrypted', async () => {
  await assert.rejects(encryptFile(new File(['x'], '../unsafe')), { code: 'invalid_input' });
});

for (const password of ['', 'набор 123']) {
  test(`ten-file encrypted transfer ${password ? 'with password' : 'with key'}`, async () => {
    const files = Array.from(
      { length: 10 },
      (_, i) =>
        new File(
          [i === 0 ? new Uint8Array() : Buffer.from(`private binary ${i}\0`.repeat(i))],
          i < 2 ? 'одинаковое имя.bin' : `файл-${i}.bin`,
        ),
    );
    const total = files.reduce((sum, file) => sum + file.size, 0);
    const encrypted = await encryptFiles(files, password, total);
    const bytes = Buffer.from(await encrypted.body.arrayBuffer());
    for (const file of files) assert.equal(bytes.includes(Buffer.from(file.name)), false);
    const result = await decryptFile(encrypted.body, encrypted.fragment, password, total);
    assert.equal(result.size, total);
    assert.equal(result.files.length, 10);
    for (const [index, file] of files.entries()) {
      assert.equal(result.files[index].name, file.name);
      assert.equal(result.files[index].size, file.size);
      assert.deepEqual(
        Buffer.from(await result.files[index].body.arrayBuffer()),
        Buffer.from(await file.arrayBuffer()),
      );
    }
    if (password)
      await assert.rejects(decryptFile(encrypted.body, encrypted.fragment, 'wrong'), {
        code: 'access_denied',
      });
    bytes[bytes.length - 1] ^= 1;
    await assert.rejects(decryptFile(new Blob([bytes]), encrypted.fragment, password), {
      code: 'decryption_failed',
    });
    await assert.rejects(encryptFiles(files, password, total - 1), { code: 'file_too_large' });
  });
}
test('file count and combined size limits are enforced before reading content', async () => {
  const file = new File(['x'], 'file.txt');
  await assert.rejects(encryptFiles([]), { code: 'invalid_input' });
  await assert.rejects(encryptFiles(Array(11).fill(file)), { code: 'invalid_input' });
  const unreadable = (size) => ({
    name: 'large.bin',
    size,
    arrayBuffer() {
      throw new Error('must not read');
    },
  });
  await assert.rejects(encryptFiles([unreadable(MAX_TOTAL_SIZE), unreadable(1)]), {
    code: 'file_too_large',
  });
  await assert.rejects(encryptFiles([unreadable(MAX_TOTAL_SIZE + 1)], '', MAX_TOTAL_SIZE * 2), {
    code: 'file_too_large',
  });
});
test('authenticated malformed manifests cannot produce downloadable files', async () => {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const fragment = '#v=1&k=' + Buffer.from(raw).toString('base64url');
  const magic = new TextEncoder().encode('SLENC001');
  for (const metadata of [
    { files: [] },
    { files: null },
    { files: Array(11).fill({ name: 'x', size: 0 }) },
    { files: [{ name: '../bad', size: 0 }] },
    { files: [{ name: 'x', size: -1 }] },
    { files: [{ name: 'x', size: 1 }] },
    { files: [{ name: 'x', size: 0.5 }] },
    { files: [{ name: 'x', size: MAX_TOTAL_SIZE + 1 }] },
    { files: [null] },
    null,
  ]) {
    const json = new TextEncoder().encode(JSON.stringify(metadata));
    const plain = new Uint8Array(4 + json.length);
    new DataView(plain.buffer).setUint32(0, json.length);
    plain.set(json, 4);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: magic },
      key,
      plain,
    );
    await assert.rejects(decryptFile(new Blob([magic, iv, encrypted]), fragment), {
      code: 'decryption_failed',
    });
  }
});
test('ten maximum-length escaped filenames fit the authenticated header', async () => {
  const files = Array.from({ length: 10 }, () => new File([], '"'.repeat(240)));
  const encrypted = await encryptFiles(files);
  const result = await decryptFile(encrypted.body, encrypted.fragment);
  assert.equal(result.files.length, 10);
  assert.equal(result.files[0].name, files[0].name);
});
