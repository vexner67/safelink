import test from 'node:test';
import assert from 'node:assert/strict';
import { encryptFile, decryptFile } from '../../internal/web/assets/crypto.js';
import {
  createRecovery,
  openRecovery,
  codeID,
  normalizeCode,
} from '../../internal/web/assets/recovery.js';

test('short code opens only the password-encrypted link and preserves exact bytes', async () => {
  const file = new File(['private lab bytes\0\n'], 'лабораторная.txt');
  const password = 'private lab password';
  const encrypted = await encryptFile(file, password);
  const recovery = await createRecovery(encrypted.fragment, password);
  assert.match(recovery.code, /^[2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}$/);
  assert.equal(recovery.id.length, 32);
  assert.equal(recovery.capsule.length, 206);
  assert.equal(recovery.id, await codeID(recovery.code.toLowerCase().replace('-', ' ')));
  const stored = Buffer.from(recovery.capsule.slice(2), 'base64url');
  for (const secret of [encrypted.fragment, password, file.name, 'private lab bytes'])
    assert.equal(stored.includes(Buffer.from(secret)), false);
  const opened = await openRecovery(recovery.code.toLowerCase(), password, recovery.capsule);
  assert.equal(opened.fragment, encrypted.fragment);
  const decrypted = await decryptFile(encrypted.body, opened.fragment, password);
  assert.equal(decrypted.name, file.name);
  assert.deepEqual(
    Buffer.from(await decrypted.body.arrayBuffer()),
    Buffer.from(await file.arrayBuffer()),
  );
  await assert.rejects(openRecovery(recovery.code, 'wrong password', recovery.capsule), {
    code: 'recovery_failed',
  });
  const another = await createRecovery(encrypted.fragment, password);
  assert.notEqual(another.id, recovery.id);
  assert.notEqual(another.capsule, recovery.capsule);
  await assert.rejects(openRecovery(another.code, password, recovery.capsule), {
    code: 'recovery_failed',
  });
  for (const index of [0, 16, 28, stored.length - 1]) {
    const damaged = Buffer.from(stored);
    damaged[index] ^= 1;
    await assert.rejects(
      openRecovery(recovery.code, password, '1.' + damaged.toString('base64url')),
      { code: 'recovery_failed' },
    );
  }
  for (const capsule of [
    '',
    recovery.capsule.slice(0, -1),
    recovery.capsule + 'A',
    recovery.capsule.replace('1.', '2.'),
  ])
    await assert.rejects(openRecovery(recovery.code, password, capsule), {
      code: 'recovery_failed',
    });
});
test('recovery refuses unprotected links, empty passwords and malformed codes', async () => {
  const unprotected = await encryptFile(new File(['x'], 'x'));
  await assert.rejects(createRecovery(unprotected.fragment, 'password'), {
    code: 'recovery_failed',
  });
  const protectedFile = await encryptFile(new File(['x'], 'x'), 'password');
  await assert.rejects(createRecovery(protectedFile.fragment, ''), { code: 'recovery_failed' });
  for (const code of ['', '12345-67890', 'ABCDE', 'ABCDE/FGHJK', 'АБВГД-ЕЖЗИК', 'A'.repeat(100)])
    assert.throws(() => normalizeCode(code), { code: 'invalid_code' });
});
