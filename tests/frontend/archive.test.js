import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { archiveFiles } from '../../internal/web/assets/archive.js';

test('ZIP reader verifies CRC, unicode, binary, empty files and collision-safe names', async () => {
  const files = [
    { name: 'повтор.bin', body: new Blob([]) },
    { name: 'повтор.bin', body: new Blob([new Uint8Array([0, 255, 1, 2])]) },
    { name: 'повтор (2).bin', body: new Blob(['reserved']) },
    { name: 'документ.txt', body: new Blob(['привет\n']) },
  ];
  const archive = await archiveFiles(files);
  const result = spawnSync(
    'python3',
    [
      '-c',
      `
import io, json, sys, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as archive:
    assert archive.testzip() is None
    print(json.dumps([{'name': item.filename, 'bytes': list(archive.read(item))} for item in archive.infolist()]))
`,
    ],
    { input: Buffer.from(await archive.body.arrayBuffer()), encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr);
  const entries = JSON.parse(result.stdout);
  assert.deepEqual(
    entries.map((entry) => entry.name),
    ['повтор.bin', 'повтор (3).bin', 'повтор (2).bin', 'документ.txt'],
  );
  for (const [index, file] of files.entries())
    assert.deepEqual(entries[index].bytes, [...new Uint8Array(await file.body.arrayBuffer())]);
});

test('cancelled archive creation does not produce a download', async () => {
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(archiveFiles([{ name: 'x', body: new Blob(['x']) }], controller.signal), {
    name: 'AbortError',
  });
  const pending = new AbortController();
  const archive = archiveFiles(
    [{ name: 'x', body: new Blob([new Uint8Array(3 * 1024 * 1024)]) }],
    pending.signal,
  );
  setTimeout(() => pending.abort(), 0);
  await assert.rejects(archive, { name: 'AbortError' });
});
