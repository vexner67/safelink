import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
test('frontend keeps buildless HTML and JavaScript with CSP-compatible layout styles', async () => {
  const assets = new URL('../../internal/web/assets/', import.meta.url);
  assert.deepEqual((await readdir(assets)).sort(), [
    'archive.js',
    'crypto.js',
    'index.html',
    'main.js',
    'qrcode.js',
    'recovery.js',
  ]);
  const html = await readFile(new URL('index.html', assets), 'utf8');
  const js = await readFile(new URL('main.js', assets), 'utf8');
  assert.doesNotMatch(html + js, /style=|\.style\b/);
});
