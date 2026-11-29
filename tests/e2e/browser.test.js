import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';

let server, browser, origin, temporary;
const screenshots = resolve('work/screenshots');
async function freePort() {
  const probe = createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  return port;
}
async function waitForServer() {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (server.exitCode !== null) throw new Error('server exited during startup');
    try {
      if ((await fetch(`${origin}/healthz`)).ok) return;
    } catch {
      /* startup */
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error('server startup timeout');
}
before(async () => {
  await mkdir('work', { recursive: true });
  await mkdir(screenshots, { recursive: true });
  temporary = await mkdtemp(resolve('work/e2e-'));
  const port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  browser = await chromium.launch();
});
// Reset request quotas between independent scenarios without changing production limits.
beforeEach(async () => {
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await once(server, 'exit');
  }
  server = spawn(resolve('bin/safelink'), [], {
    env: {
      ...process.env,
      SAFELINK_MASTER_KEY: '',
      SAFELINK_ADDR: new URL(origin).host,
      SAFELINK_PUBLIC_URL: origin,
      SAFELINK_DATA_DIR: `${temporary}/data`,
      SAFELINK_MAX_FILE_BYTES: '104857600',
    },
    stdio: 'ignore',
  });
  await waitForServer();
});
after(async () => {
  await browser?.close();
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await once(server, 'exit');
  }
  if (temporary) await rm(temporary, { recursive: true, force: true });
});

test('plain HTML upload, password, exact download and sender deletion', async () => {
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();
  const errors = [];
  const requests = [];
  context.on('request', (request) => {
    if (request.url().includes('/api/'))
      requests.push({
        url: request.url(),
        headers: request.headers(),
        body: request.postDataBuffer(),
      });
  });
  page.on('pageerror', (error) => errors.push(error.message));
  try {
    for (const password of ['', 'пароль 123']) {
      await page.goto(origin);
      await page.locator('#upload fieldset').first().waitFor();
      await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
      assert.equal(await page.locator('style').count(), 1);
      assert.equal(await page.locator('[style]').count(), 0);
      assert.equal(await page.locator('#app').getAttribute('data-screen'), 'upload');
      assert.equal(await page.locator('#file').isVisible(), true);
      assert.equal(await page.getByLabel('Выберите файлы', { exact: true }).isVisible(), true);
      const audit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
      assert.deepEqual(
        audit.violations.map((v) => v.id),
        [],
        JSON.stringify(audit.violations.map(({ id, nodes }) => ({ id, nodes }))),
      );
      const payload = Buffer.from('binary\0data\n'.repeat(1000));
      await page.locator('#file').setInputFiles({
        name: 'пример.bin',
        mimeType: 'application/octet-stream',
        buffer: payload,
      });
      await page.locator('#password').fill(password);
      await page.getByRole('button', { name: 'Создать ссылку' }).click();
      await page.locator('#link').waitFor();
      const link = await page.locator('#link').inputValue();
      assert.equal(await page.locator('#link-help, #password-note').count(), 0);
      assert.equal(
        await page
          .locator('#link')
          .evaluate((node) => getComputedStyle(node).fontFamily.includes('monospace')),
        true,
      );
      const uploadRequest = requests.filter((r) => r.headers['x-safelink-encryption']).at(-1);
      assert.ok(uploadRequest);
      assert.equal(uploadRequest.headers['x-file-name'], undefined);
      assert.equal(uploadRequest.headers['x-file-password'], undefined);
      const fileID = new URL(link).pathname.split('/').at(-1);
      const stored = await readFile(`${temporary}/data/files/${fileID}/blob`);
      assert.equal(stored.subarray(0, 8).toString(), 'SLENC001');
      assert.equal(stored.includes(payload), false);
      const metadata = await readFile(`${temporary}/data/files/${fileID}/metadata.json`, 'utf8');
      assert.equal(metadata.includes('пример.bin'), false);
      assert.equal(metadata.includes(new URL(link).hash), false);
      if (password) assert.equal(metadata.includes(password), false);
      if (password) assert.equal(stored.includes(Buffer.from(password)), false);
      if (!password) {
        const damaged = await context.newPage();
        let downloads = 0;
        damaged.on('download', () => downloads++);
        await damaged.route('**/download', async (route) => {
          const response = await route.fetch();
          const bytes = await response.body();
          bytes[bytes.length - 1] ^= 1;
          await route.fulfill({ response, body: bytes });
        });
        await damaged.goto(link);
        await damaged
          .getByRole('status')
          .filter({ hasText: 'Не удалось расшифровать файл' })
          .waitFor();
        assert.equal(downloads, 0);
        await damaged.close();
        const incomplete = await context.newPage();
        await incomplete.goto(link.split('#')[0]);
        await incomplete.getByRole('status').filter({ hasText: 'Ссылка неполная' }).waitFor();
        assert.equal(await incomplete.locator('#download').count(), 0);
        await incomplete.close();
      }

      assert.ok(link.includes(password ? '#v=1&p=' : '#v=1&k='));
      const downgrade = await context.newPage();
      await downgrade.route(`**/api/v1/files/${fileID}`, async (route) => {
        const response = await route.fetch();
        const metadata = await response.json();
        await route.fulfill({
          json: { ...metadata, encryption: 'server_side_aes_256_gcm', password_protected: true },
        });
      });
      await downgrade.goto(link);
      await downgrade
        .getByRole('status')
        .filter({ hasText: 'Формат файла не соответствует' })
        .waitFor();
      assert.equal(await downgrade.locator('#password').count(), 0);
      await downgrade.close();
      const recipient = await context.newPage();
      let previewDownloads = 0;
      recipient.on('download', () => previewDownloads++);
      await recipient.goto(link);
      await recipient.locator('#download').waitFor();
      assert.equal(await recipient.locator('#save-all').isHidden(), true);
      assert.doesNotMatch(
        await recipient.locator('body').innerText(),
        /Файл защищен сквозным шифрованием/,
      );
      assert.equal(await recipient.locator('#password-row').isVisible(), Boolean(password));
      if (password) {
        await recipient.locator('#password').fill('wrong');
        await recipient.getByRole('button', { name: 'Расшифровать', exact: true }).click();
        await recipient.getByRole('status').filter({ hasText: 'Неверный пароль' }).waitFor();
        assert.equal(previewDownloads, 0);
        await recipient.locator('#password').fill(password);
        await recipient.locator('#password').press('Enter');
        await recipient.locator('.file-details .filename').waitFor();
        await recipient.locator('#save').waitFor();
        assert.equal(await recipient.locator('#password-row').isHidden(), true);
        assert.equal(previewDownloads, 0);
      }
      const downloaded = recipient.waitForEvent('download');
      await recipient.locator('#save').click();
      const download = await downloaded;
      assert.equal(download.suggestedFilename(), 'пример.bin');
      assert.deepEqual(await readFile(await download.path()), payload);
      await page.locator('main summary').click();
      await page.getByRole('button', { name: 'Подтвердить удаление' }).click();
      await page.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
      await recipient.reload();
      await recipient.getByRole('status').filter({ hasText: 'Файл удален' }).waitFor();
      await recipient.close();
    }
    await page.goto(origin + '/f/invalid');
    await page.getByRole('heading', { name: 'Страница не найдена' }).waitFor();
    assert.equal(
      requests.some(
        (r) => r.url.includes('/unlock') || r.url.includes('#') || r.url.includes('пароль'),
      ),
      false,
    );
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
  }
});
test('configuration failure blocks uploads and can recover', async () => {
  const context = await browser.newContext();
  const page = await context.newPage();
  let ready = false;
  try {
    await page.route('**/api/v1/config', async (route) => {
      const response = await route.fetch();
      const config = await response.json();
      if (ready) await route.fulfill({ json: config });
      else await route.fulfill({ status: 503, json: { error: 'busy' } });
    });
    await page.goto(origin);
    await page.getByRole('status').filter({ hasText: 'Сервис занят' }).waitFor();
    assert.equal(
      await page
        .locator('#upload fieldset')
        .evaluateAll((nodes) => nodes.length === 1 && nodes.every((node) => node.disabled)),
      true,
    );
    ready = true;
    await page.getByRole('button', { name: 'Повторить' }).click();
    await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
  } finally {
    await context.close();
  }
});

test('centered transfer, complete filenames and receive links work on desktop and mobile', async () => {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  try {
    await page.goto(origin);
    await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
    assert.equal(await page.locator('#limits').innerText(), 'До 10 файлов, общий размер до 100 МБ');
    assert.doesNotMatch(await page.locator('body').innerText(), /антивирус готов/);
    assert.equal(
      await page.locator('label[for="password"]').evaluate((node) => {
        const range = document.createRange();
        range.selectNodeContents(node);
        return range.getClientRects().length;
      }),
      1,
    );
    const bounds = await page.locator('main').boundingBox();
    assert.ok(Math.abs(bounds.x + bounds.width / 2 - 720) < 1);
    await page.screenshot({ path: `${screenshots}/plain-centered-desktop.png`, fullPage: true });
    const name = 'очень_длинное_название_файла_для_проверки_переноса_строк_на_мобильном_экране.pdf';
    await page
      .locator('#file')
      .setInputFiles({ name, mimeType: 'application/pdf', buffer: Buffer.from('layout test') });
    assert.equal(await page.locator('#selected-file .filename').innerText(), name);
    await page.setViewportSize({ width: 320, height: 740 });
    assert.equal(
      await page.locator('#selected-file').evaluate((el) => el.scrollWidth <= el.clientWidth),
      true,
    );
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      true,
    );
    await page.screenshot({ path: `${screenshots}/plain-centered-mobile.png`, fullPage: true });
    await page.getByRole('button', { name: 'Создать ссылку' }).click();
    await page.locator('#link').waitFor();
    assert.equal(await page.locator('.file-details .filename').innerText(), name);
    assert.equal(
      await page.locator('.filename').evaluate((el) => el.scrollWidth <= el.clientWidth),
      true,
    );
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      true,
    );
    await page.screenshot({ path: `${screenshots}/plain-share-mobile.png`, fullPage: true });
    assert.equal(
      await page.getByText('Ссылка действует до', { exact: true }).evaluate((node) => {
        const range = document.createRange();
        range.selectNodeContents(node);
        return range.getClientRects().length;
      }),
      1,
    );
    const link = await page.locator('#link').inputValue();
    const recipient = await context.newPage();
    await recipient.goto(origin);
    await recipient.getByRole('link', { name: 'Получить', exact: true }).click();
    await recipient
      .locator('#receive-link')
      .fill('https://example.com/f/abcdefghijklmnopqrstuvwxyz123456');
    await recipient.getByRole('button', { name: 'Открыть передачу' }).click();
    await recipient
      .getByRole('status')
      .filter({ hasText: 'Вставьте полную ссылку на файл с этого сайта' })
      .waitFor();
    await recipient.locator('#receive-link').fill(link);
    await recipient.getByRole('button', { name: 'Открыть передачу' }).click();
    await recipient.locator('#download').waitFor();
    await recipient.locator('.file-details .filename').waitFor();
    assert.equal(await recipient.locator('.file-details .filename').innerText(), name);
    await page.locator('main summary').click();
    await page.getByRole('button', { name: 'Подтвердить удаление' }).click();
    await page.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
  } finally {
    await context.close();
  }
});

test('ten files share one encrypted link and download exactly, with and without a password', async () => {
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 320, height: 740 },
  });
  const sender = await context.newPage();
  const requests = [];
  context.on('request', (request) => {
    if (request.url().includes('/api/'))
      requests.push({
        url: request.url(),
        headers: request.headers(),
        body: request.postDataBuffer(),
      });
  });
  try {
    for (const password of ['', 'пакет 123']) {
      const files = Array.from({ length: 10 }, (_, i) => ({
        name: i < 2 ? 'повтор.bin' : `частный-файл-${i}.bin`,
        mimeType: 'application/octet-stream',
        buffer: i === 0 ? Buffer.alloc(0) : Buffer.from(`private-content-${i}\0`.repeat(30)),
      }));
      await sender.goto(origin);
      await sender.waitForFunction(() => !document.querySelector('fieldset').disabled);
      await sender.locator('#file').setInputFiles(files);
      await sender.locator('#password').fill(password);
      await sender.getByRole('button', { name: 'Создать ссылку' }).click();
      await sender.locator('#link').waitFor();
      assert.equal(await sender.locator('.file-details .filename').count(), 10);
      const link = await sender.locator('#link').inputValue();
      const id = new URL(link).pathname.split('/').at(-1);
      const stored = await readFile(`${temporary}/data/files/${id}/blob`);
      const metadata = await readFile(`${temporary}/data/files/${id}/metadata.json`, 'utf8');
      const upload = requests.filter((request) => request.headers['x-safelink-encryption']).at(-1);
      assert.ok(upload);
      const ciphertext = await context.request.get(`${origin}/api/v1/files/${id}/download`);
      assert.deepEqual(await ciphertext.body(), stored);
      if (password) assert.equal(stored.includes(Buffer.from(password)), false);
      for (const file of files) {
        assert.equal(stored.includes(Buffer.from(file.name)), false);
        assert.equal(metadata.includes(file.name), false);
        if (file.buffer.length) assert.equal(stored.includes(file.buffer), false);
      }
      assert.equal(metadata.includes(new URL(link).hash), false);
      for (const request of requests) {
        assert.equal(request.url.includes('#'), false);
        assert.equal(request.headers['x-file-name'], undefined);
        assert.equal(request.headers['x-file-password'], undefined);
        if (password && request.body)
          assert.equal(request.body.includes(Buffer.from(password)), false);
      }
      const recipient = await context.newPage();
      let previewDownloads = 0;
      recipient.on('download', () => previewDownloads++);
      await recipient.goto(link);
      if (password) {
        assert.equal(await recipient.locator('.file-details .filename').count(), 0);
        await recipient.locator('#password').fill('wrong');
        await recipient.locator('#unlock').click();
        await recipient.getByRole('status').filter({ hasText: 'Неверный пароль' }).waitFor();
        await recipient.locator('#password').fill(password);
        await recipient.locator('#unlock').click();
      }
      await recipient.locator('[data-file-index="9"]').waitFor();
      assert.equal(previewDownloads, 0);
      const audit = await new AxeBuilder({ page: recipient })
        .withTags(['wcag2a', 'wcag2aa'])
        .analyze();
      assert.deepEqual(
        audit.violations.map((violation) => violation.id),
        [],
      );
      assert.equal(
        await recipient.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
        JSON.stringify(
          await recipient.evaluate(() =>
            [...document.querySelectorAll('body *')]
              .filter(
                (el) => el.getBoundingClientRect().right > innerWidth && !el.closest('.ticker'),
              )
              .map((el) => ({
                tag: el.tagName,
                cls: el.className,
                right: el.getBoundingClientRect().right,
              })),
          ),
        ),
      );
      for (const [index, file] of files.entries()) {
        const saved = recipient.waitForEvent('download');
        await recipient.locator(`[data-file-index="${index}"]`).click();
        const download = await saved;
        assert.equal(download.suggestedFilename(), file.name);
        assert.deepEqual(await readFile(await download.path()), file.buffer);
      }
      // Separate the ZIP download from the preceding burst of ten individual saves.
      await new Promise((resolve) => setTimeout(resolve, 1200));
      const zipDownload = recipient.waitForEvent('download');
      await recipient.getByRole('button', { name: 'Скачать все', exact: true }).click();
      await recipient.waitForFunction(() => document.querySelector('#cancel-row').hidden);
      assert.equal(
        await recipient.getByRole('status').innerText(),
        'Файл передан браузеру для сохранения',
      );
      const zip = await zipDownload;
      assert.equal(zip.suggestedFilename(), 'safelink.zip');
      const extracted = spawnSync(
        'python3',
        [
          '-c',
          `
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    assert archive.testzip() is None
    print(json.dumps([{'name': item.filename, 'bytes': list(archive.read(item))} for item in archive.infolist()]))
`,
          await zip.path(),
        ],
        { encoding: 'utf8' },
      );
      assert.equal(extracted.status, 0, extracted.stderr);
      const entries = JSON.parse(extracted.stdout);
      assert.equal(entries.length, 10);
      for (const [index, entry] of entries.entries()) {
        assert.equal(entry.name, index === 1 ? 'повтор (2).bin' : files[index].name);
        assert.deepEqual(Buffer.from(entry.bytes), files[index].buffer);
      }
      await recipient.screenshot({
        path: `${screenshots}/multi-receive-mobile.png`,
        fullPage: true,
      });
      const tampered = await context.newPage();
      let saves = 0;
      tampered.on('download', () => saves++);
      await tampered.route('**/download', async (route) => {
        const response = await route.fetch();
        const bytes = await response.body();
        bytes[bytes.length - 1] ^= 1;
        await route.fulfill({ response, body: bytes });
      });
      await tampered.goto(link);
      if (password) {
        await tampered.locator('#password').fill(password);
        await tampered.locator('#unlock').click();
      }
      await tampered
        .getByRole('status')
        .filter({ hasText: 'Не удалось расшифровать файл' })
        .waitFor();
      assert.equal(await tampered.locator('[data-file-index]').count(), 0);
      assert.equal(await tampered.locator('#save-all').isHidden(), true);
      assert.equal(saves, 0);
      await tampered.close();
      await sender.locator('main summary').click();
      await sender.locator('#delete').click();
      await sender.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
      let afterDeletion = 0;
      recipient.on('download', () => afterDeletion++);
      await recipient.locator('[data-file-index="0"]').click();
      await recipient.getByRole('status').filter({ hasText: 'Файл удален' }).waitFor();
      await recipient.locator('#save-all').click();
      await recipient.getByRole('status').filter({ hasText: 'Файл удален' }).waitFor();
      assert.equal(afterDeletion, 0);
      await recipient.close();
    }
  } finally {
    await context.close();
  }
});

test('file count and combined size overflow never upload and corrected selection recovers', async () => {
  const context = await browser.newContext();
  const page = await context.newPage();
  let uploads = 0;
  page.on('request', (request) => {
    if (request.method() === 'POST') uploads++;
  });
  try {
    await page.route('**/api/v1/config', async (route) => {
      const response = await route.fetch();
      await route.fulfill({ json: { ...(await response.json()), max_file_size: 12 } });
    });
    await page.goto(origin);
    await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
    const file = { name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from('1234567') };
    await page.locator('#file').setInputFiles(Array(11).fill(file));
    await page.getByRole('status').filter({ hasText: 'до 10 файлов' }).waitFor();
    await page.locator('#file').setInputFiles([file, file]);
    await page.getByRole('status').filter({ hasText: 'Общий размер файлов превышает' }).waitFor();
    assert.equal(uploads, 0);
    await page.locator('#file').setInputFiles([{ ...file, buffer: Buffer.from('12345') }, file]);
    await page.getByRole('button', { name: 'Создать ссылку' }).click();
    await page.locator('#link').waitFor();
    assert.equal(uploads, 1);
    await page.locator('main summary').click();
    await page.locator('#delete').click();
    await page.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
  } finally {
    await context.close();
  }
});

test('successive picks accumulate, sizes in MB are shown, and removal updates the transfer', async () => {
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();
  try {
    await page.goto(origin);
    await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
    const first = { name: 'первый.txt', mimeType: 'text/plain', buffer: Buffer.from('abc') };
    const second = {
      name: 'второй.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(1024, 7),
    };
    const empty = { name: 'пустой.txt', mimeType: 'text/plain', buffer: Buffer.alloc(0) };
    await page.locator('#file').setInputFiles(first);
    await page.locator('#file').setInputFiles([second, empty]);
    assert.deepEqual(await page.locator('#selected-file .filename').allTextContents(), [
      first.name,
      second.name,
      empty.name,
    ]);
    assert.match(await page.locator('#selected-file').innerText(), /0,000003 МБ/);
    assert.match(await page.locator('#selected-file').innerText(), /0,000977 МБ/);
    assert.match(await page.locator('#selected-file').innerText(), /0 МБ/);
    assert.match(await page.locator('#selected-size').innerText(), /0,000979 МБ/);
    await page.getByRole('button', { name: `Убрать ${first.name}`, exact: true }).click();
    assert.deepEqual(await page.locator('#selected-file .filename').allTextContents(), [
      second.name,
      empty.name,
    ]);
    assert.match(await page.locator('#selected-size').innerText(), /0,000977 МБ/);
    // A rejected addition must preserve the previously selected files.
    await page.locator('#file').setInputFiles(Array(9).fill(first));
    await page.getByRole('status').filter({ hasText: 'до 10 файлов' }).waitFor();
    assert.equal(await page.locator('#selected-file li').count(), 2);
    await page.getByRole('button', { name: 'Создать ссылку' }).click();
    await page.locator('#link').waitFor();
    assert.deepEqual(await page.locator('.file-details .filename').allTextContents(), [
      second.name,
      empty.name,
    ]);
    assert.match(await page.locator('.file-details').innerText(), /0,000977 МБ/);
    const recipient = await context.newPage();
    await recipient.goto(await page.locator('#link').inputValue());
    await recipient.locator('[data-file-index="1"]').waitFor();
    assert.deepEqual(await recipient.locator('.file-details .filename').allTextContents(), [
      second.name,
      empty.name,
    ]);
    const downloaded = recipient.waitForEvent('download');
    await recipient.locator('[data-file-index="0"]').click();
    assert.deepEqual(await readFile(await (await downloaded).path()), second.buffer);
    await page.locator('main summary').click();
    await page.locator('#delete').click();
    await page.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
    await page.goto(origin);
    await page.waitForFunction(() => !document.querySelector('fieldset').disabled);
    await page.locator('#file').setInputFiles(first);
    await page.getByRole('button', { name: `Убрать ${first.name}`, exact: true }).click();
    assert.equal(await page.locator('#selected-file').isHidden(), true);
    assert.equal(await page.locator('#selected-size').isHidden(), true);
    await page.getByRole('button', { name: 'Создать ссылку' }).click();
    await page.getByRole('status').filter({ hasText: 'Выберите файлы' }).waitFor();
  } finally {
    await context.close();
  }
});

test('native frontend has no animation and dropped files use the encrypted upload flow', async () => {
  const context = await browser.newContext({
    reducedMotion: 'reduce',
    viewport: { width: 390, height: 844 },
  });
  const page = await context.newPage();
  try {
    await page.goto(origin);
    await page.waitForFunction(() => !document.querySelector('#upload fieldset').disabled);
    assert.equal(await page.locator('#motion-toggle, .mascot').count(), 0);
    const transfer = await page.evaluateHandle(() => {
      const data = new DataTransfer();
      data.items.add(
        new File(['dropped, kept private'], 'drop-secret.txt', { type: 'text/plain' }),
      );
      return data;
    });
    await page.locator('#drop-zone').dispatchEvent('dragenter', { dataTransfer: transfer });
    await page.locator('#drop-zone').dispatchEvent('drop', { dataTransfer: transfer });
    await transfer.dispose();
    assert.equal(await page.locator('#selected-file .filename').innerText(), 'drop-secret.txt');
    await page.getByRole('button', { name: 'Создать ссылку' }).click();
    await page.locator('#link').waitFor();
    assert.equal(await page.locator('.confetti').count(), 0);
    const recipient = await context.newPage();
    await recipient.goto(await page.locator('#link').inputValue());
    const downloading = recipient.waitForEvent('download');
    await recipient.getByRole('button', { name: 'Скачать: drop-secret.txt', exact: true }).click();
    const download = await downloading;
    assert.equal((await readFile(await download.path())).toString(), 'dropped, kept private');
    assert.equal(download.suggestedFilename(), 'drop-secret.txt');
  } finally {
    await context.close();
  }
});

test('QR decodes to the complete private link; short code and password open it on another device', async () => {
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 320, height: 740 },
  });
  const sender = await context.newPage();
  const requests = [];
  context.on('request', (request) => {
    if (request.url().includes('/api/'))
      requests.push({
        url: request.url(),
        headers: request.headers(),
        body: request.postDataBuffer(),
      });
  });
  const password = 'лаба дома 123';
  const payload = Buffer.from('private lab\0binary\n'.repeat(100));
  try {
    await sender.goto(origin);
    await sender.waitForFunction(() => !document.querySelector('#upload fieldset').disabled);
    assert.ok(await sender.locator('#ttl option[value="604800"]').count());
    assert.ok(await sender.locator('#ttl option[value="1209600"]').count());
    await sender
      .locator('#file')
      .setInputFiles({ name: 'лаба.bin', mimeType: 'application/octet-stream', buffer: payload });
    await sender.locator('#password').fill(password);
    await sender.locator('#ttl').selectOption('1209600');
    await sender.getByRole('button', { name: 'Создать ссылку' }).click();
    await sender.locator('#link').waitFor();
    const link = await sender.locator('#link').inputValue();
    assert.equal(await sender.locator('#code-available').isVisible(), true);
    assert.equal(await sender.locator('#code-unavailable').isHidden(), true);
    const code = await sender.locator('#recovery-code').inputValue();
    const id = new URL(link).pathname.split('/').at(-1);
    const image = await sender.locator('#qr-code').evaluate((canvas) => ({
      width: canvas.width,
      height: canvas.height,
      data: [...canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data],
    }));
    const { default: jsQR } = await import('jsqr');
    const decoded = jsQR(new Uint8ClampedArray(image.data), image.width, image.height);
    assert.equal(decoded?.data, link);
    assert.equal(
      await sender.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      true,
    );
    const audit = await new AxeBuilder({ page: sender }).withTags(['wcag2a', 'wcag2aa']).analyze();
    assert.deepEqual(
      audit.violations.map((v) => v.id),
      [],
    );
    const recipient = await context.newPage();
    await recipient.goto(origin + '/#receive');
    await recipient.locator('#receive-code-value').fill('abc');
    await recipient.locator('#receive-password').fill(password);
    await recipient.getByRole('button', { name: 'Получить файлы', exact: true }).click();
    await recipient.getByRole('status').filter({ hasText: 'Введите код из 10 символов' }).waitFor();
    await recipient.locator('#receive-code-value').fill(code.toLowerCase().replace('-', ' '));
    await recipient.locator('#receive-password').fill('wrong password');
    await recipient.getByRole('button', { name: 'Получить файлы', exact: true }).click();
    await recipient
      .getByRole('status')
      .filter({ hasText: 'Неверный пароль или код получения' })
      .waitFor();
    assert.equal(await recipient.locator('#save').count(), 0);
    await recipient.locator('#receive-password').fill(password);
    await recipient.getByRole('button', { name: 'Получить файлы', exact: true }).click();
    await recipient.locator('#save').waitFor();
    assert.equal(recipient.url(), link);
    assert.equal(await recipient.locator('#password-row').isHidden(), true);
    const saved = recipient.waitForEvent('download');
    await recipient.locator('#save').click();
    assert.deepEqual(await readFile(await (await saved).path()), payload);
    const raw = await readFile(`${temporary}/data/files/${id}/metadata.json`, 'utf8');
    const metadata = JSON.parse(raw);
    assert.equal(typeof metadata.recovery_capsule, 'string');
    for (const secret of [password, code, code.replace('-', ''), new URL(link).hash, 'лаба.bin'])
      assert.equal(raw.includes(secret), false);
    const corrupted = await context.newPage();
    await corrupted.route('**/recovery', async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      const bytes = Buffer.from(json.capsule.slice(2), 'base64url');
      bytes[40] ^= 1;
      await route.fulfill({ json: { capsule: '1.' + bytes.toString('base64url') } });
    });
    await corrupted.goto(origin + '/#receive');
    await corrupted.locator('#receive-code-value').fill(code);
    await corrupted.locator('#receive-password').fill(password);
    await corrupted.getByRole('button', { name: 'Получить файлы', exact: true }).click();
    await corrupted
      .getByRole('status')
      .filter({ hasText: 'Неверный пароль или код получения' })
      .waitFor();
    assert.equal(await corrupted.locator('#save').count(), 0);
    for (const r of requests) {
      assert.equal(r.url.includes('#'), false);
      for (const secret of [password, code, new URL(link).hash]) {
        assert.equal(r.url.includes(secret), false);
        assert.equal(JSON.stringify(r.headers).includes(secret), false);
        if (r.body) assert.equal(r.body.includes(Buffer.from(secret)), false);
      }
    }
    await sender.screenshot({ path: `${screenshots}/qr-and-code-mobile.png`, fullPage: true });
    await sender.locator('main summary').click();
    await sender.locator('#delete').click();
    await sender.getByRole('heading', { name: 'Файл удален', exact: true }).waitFor();
    await recipient.goto(origin + '/#receive');
    await recipient.locator('#receive-code-value').fill(code);
    await recipient.locator('#receive-password').fill(password);
    await recipient.getByRole('button', { name: 'Получить файлы', exact: true }).click();
    await recipient
      .getByRole('status')
      .filter({ hasText: 'Код не найден или срок доступа истек' })
      .waitFor();
  } finally {
    await context.close();
  }
});

test('unprotected transfers have a scannable QR without a recovery code', async () => {
  const context = await browser.newContext();
  const sender = await context.newPage();
  try {
    await sender.goto(origin);
    await sender.waitForFunction(() => !document.querySelector('#upload fieldset').disabled);
    await sender.locator('#file').setInputFiles({
      name: 'qr.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('QR transfer'),
    });
    await sender.getByRole('button', { name: 'Создать ссылку' }).click();
    await sender.locator('#link').waitFor();
    assert.equal(await sender.locator('#code-available').isHidden(), true);
    assert.equal(await sender.locator('#code-unavailable').isVisible(), true);
    assert.match(await sender.locator('#code-unavailable').innerText(), /при отправке с паролем/);
    const pixels = await sender.locator('#qr-code').evaluate((c) => ({
      width: c.width,
      height: c.height,
      data: [...c.getContext('2d').getImageData(0, 0, c.width, c.height).data],
    }));
    const { default: jsQR } = await import('jsqr');
    assert.equal(
      jsQR(new Uint8ClampedArray(pixels.data), pixels.width, pixels.height)?.data,
      await sender.locator('#link').inputValue(),
    );
  } finally {
    await context.close();
  }
});
