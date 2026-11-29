import { codeID, createRecovery, openRecovery } from './recovery.js';
import qrcode from './qrcode.js';
import { archiveFiles } from './archive.js';
import {
  ENCRYPTION,
  MAX_FILES,
  MAX_TOTAL_SIZE,
  encryptFiles,
  decryptFile,
  parseLink,
} from './crypto.js';
const app = document.querySelector('#app');
const encoder = new TextEncoder();
const errors = {
  invalid_code: 'Введите код из 10 символов',
  recovery_failed: 'Неверный пароль или код получения',
  code_conflict: 'Не удалось создать код. Повторите отправку',
  access_denied: 'Неверный пароль или поврежден ключ в ссылке',
  crypto_unavailable:
    'Браузер не поддерживает шифрование. Откройте сайт по https в современном браузере',
  invalid_link: 'Ссылка неполная или повреждена. Скопируйте ее целиком, включая часть после #',
  decryption_failed: 'Не удалось расшифровать файл: неверный ключ или файл поврежден',
  encryption_mismatch: 'Формат файла не соответствует зашифрованной ссылке',
  not_found: 'Файл удален или срок ссылки истек',
  invalid_input: 'Проверьте имя файла, пароль и срок хранения',
  file_too_large: 'Файл слишком большой',
  storage_full: 'Хранилище заполнено',
  busy: 'Сервис занят. Повторите позже',
  rate_limited: 'Слишком много запросов',
  origin_denied: 'Адрес сайта не соответствует настройкам сервера',
};
function show(screen) {
  const template = document.querySelector(`#${screen}-screen`);
  app.replaceChildren(template.content.cloneNode(true));
  app.dataset.screen = screen;
  document.querySelectorAll('[data-nav]').forEach((link) => {
    if (link.dataset.nav === screen) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  const paragraph = document.createElement('p');
  const message = document.createElement('span');
  message.id = 'status';
  message.setAttribute('role', 'status');
  message.setAttribute('aria-live', 'polite');
  paragraph.className = 'status-box';
  paragraph.hidden = true;
  paragraph.append(message);
  app.append(paragraph);
  app.setAttribute('aria-busy', 'false');
}
function status(message) {
  const element = document.querySelector('#status');
  element.textContent = message;
  element.parentElement.hidden = !message;
}
function report(error) {
  status(
    error.name === 'AbortError'
      ? 'Операция отменена или время ожидания истекло'
      : (errors[error.code] || 'Не удалось завершить операцию. Попробуйте снова') +
          (error.retryAfter ? `. Повторите через ${error.retryAfter} с` : ''),
  );
}
async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(180000),
    ...options,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw Object.assign(new Error('request failed'), {
      code: body.error,
      status: response.status,
      retryAfter: response.headers.get('Retry-After'),
    });
  }
  return response;
}
const endpoint = (id) => `/api/v1/files/${encodeURIComponent(id)}`;
function formatSize(bytes) {
  return `${new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 6 }).format(bytes / (1024 * 1024))} МБ`;
}
function details(file) {
  const section = document.createElement('dl');
  section.className = 'file-details';
  section.setAttribute('aria-label', 'Информация о файле');
  for (const [label, value, className] of [
    ...(file.files || [file]).map((entry, index) => [
      file.files ? `Файл ${index + 1}` : 'Файл',
      entry.name,
      'filename',
    ]),
    ['Размер', formatSize(file.size), ''],
    ['Ссылка действует до', new Date(file.expires_at).toLocaleString('ru-RU'), ''],
  ]) {
    const row = document.createElement('div');
    const title = document.createElement('dt');
    const content = document.createElement('dd');
    title.textContent = label;
    content.textContent = value;
    content.className = className;
    row.append(title, content);
    section.append(row);
  }
  app.querySelector('h2').after(section);
}
function receive() {
  show('receive');
  const codeForm = document.querySelector('#receive-code');
  codeForm.onsubmit = async (event) => {
    event.preventDefault();
    const fieldset = codeForm.querySelector('fieldset');
    const code = document.querySelector('#receive-code-value').value;
    let password = document.querySelector('#receive-password').value;
    fieldset.disabled = true;
    status('Открытие передачи...');
    try {
      const id = await codeID(code);
      const recovery = await (await request(endpoint(id) + '/recovery')).json();
      const opened = await openRecovery(code, password, recovery.capsule);
      document.querySelector('#receive-password').value = '';
      history.replaceState(null, '', '/f/' + opened.id + opened.fragment);
      await recipient(opened.id, password);
    } catch (error) {
      if (error.status === 404) status('Код не найден или срок доступа истек');
      else report(error);
    } finally {
      password = '';
      fieldset.disabled = false;
    }
  };
  document.querySelector('#receive').onsubmit = (event) => {
    event.preventDefault();
    try {
      const url = new URL(document.querySelector('#receive-link').value.trim());
      if (
        url.origin !== location.origin ||
        url.username ||
        url.password ||
        url.search ||
        !/^\/f\/[A-Za-z0-9_-]{32}$/.test(url.pathname)
      )
        throw new Error('invalid link');
      if (url.hash) parseLink(url.hash);
      location.assign(url.pathname + url.hash);
    } catch {
      status('Вставьте полную ссылку на файл с этого сайта');
    }
  };
}
async function home() {
  show('upload');
  const picker = document.querySelector('#file');
  let selectedFiles = [];
  function renderSelection() {
    const selected = document.querySelector('#selected-file');
    selected.replaceChildren();
    selectedFiles.forEach((file, index) => {
      const row = document.createElement('li');
      const name = document.createElement('span');
      name.className = 'filename';
      name.textContent = file.name;
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.textContent = 'Убрать';
      remove.setAttribute('aria-label', `Убрать ${file.name}`);
      remove.onclick = () => {
        selectedFiles.splice(index, 1);
        renderSelection();
        status('');
        (
          selected.querySelectorAll('button')[index] ||
          selected.querySelector('button') ||
          picker
        ).focus();
      };
      const size = document.createElement('span');
      size.textContent = ` (${formatSize(file.size)}) `;
      row.append(name, size, remove);
      selected.append(row);
    });
    selected.hidden = !selectedFiles.length;
    const size = document.querySelector('#selected-size');
    const total = selectedFiles.reduce((sum, file) => sum + file.size, 0);
    const technical = document.createElement('span');
    technical.textContent = selectedFiles.length ? `Общий размер: ${formatSize(total)}` : '';
    size.replaceChildren(technical);
    size.hidden = !selectedFiles.length;
  }
  function addFiles(added) {
    if (!added.length) return;
    const next = [...selectedFiles, ...added];
    const error = selectionError(next);
    if (error) return status(error);
    selectedFiles = next;
    renderSelection();
    status('');
  }
  picker.onchange = () => {
    addFiles([...picker.files]);
    picker.value = '';
  };
  const zone = document.querySelector('#drop-zone');
  zone.addEventListener('dragover', (event) => event.preventDefault());
  zone.addEventListener('drop', (event) => {
    event.preventDefault();
    if (picker.closest('fieldset').disabled) return;
    addFiles([...event.dataTransfer.files]);
  });
  const form = document.querySelector('#upload');
  const retry = document.querySelector('#retry');
  let config;
  function selectionError(files) {
    if (files.length > MAX_FILES) return 'Можно выбрать до 10 файлов';
    if (
      files.reduce((sum, file) => sum + file.size, 0) >
      Math.min(config?.max_file_size ?? MAX_TOTAL_SIZE, MAX_TOTAL_SIZE)
    )
      return 'Общий размер файлов превышает допустимый лимит';
    return '';
  }
  async function load() {
    retry.disabled = true;
    try {
      config = await (await request('/api/v1/config')).json();
      if (!form.isConnected) return;
      const select = document.querySelector('#ttl');
      select.replaceChildren();
      const durations = [3600, 43200, 86400, 259200, 604800, 1209600].filter(
        (seconds) => seconds <= config.max_ttl_seconds,
      );
      const defaultTTL = durations.includes(config.default_ttl_seconds)
        ? config.default_ttl_seconds
        : durations.includes(86400)
          ? 86400
          : durations[0];
      for (const seconds of durations) {
        const durationsText = {
          3600: '1 час',
          43200: '12 часов',
          86400: '1 день',
          259200: '3 дня',
          604800: '7 дней',
          1209600: '14 дней',
        };
        select.add(
          new Option(durationsText[seconds], String(seconds), false, seconds === defaultTTL),
        );
      }
      document.querySelector('#limits').textContent =
        `До 10 файлов, общий размер до ${new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 2 }).format(Math.min(config.max_file_size, MAX_TOTAL_SIZE) / (1024 * 1024))} МБ`;
      if (config.encryption !== ENCRYPTION) throw { code: 'crypto_unavailable' };
      if (!globalThis.crypto?.subtle) throw { code: 'crypto_unavailable' };
      form.querySelectorAll('fieldset').forEach((fieldset) => {
        fieldset.disabled = false;
      });
      retry.hidden = true;
      status('');
    } catch (error) {
      if (!form.isConnected) return;
      form.querySelectorAll('fieldset').forEach((fieldset) => {
        fieldset.disabled = true;
      });
      retry.hidden = false;
      report(error);
    } finally {
      retry.disabled = false;
    }
  }
  retry.addEventListener('click', load);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const files = [...selectedFiles];
    const total = files.reduce((sum, file) => sum + file.size, 0);
    const password = document.querySelector('#password').value;
    if (!files.length) {
      picker.focus();
      return status('Выберите файлы');
    }
    const invalidSelection = selectionError(files);
    if (invalidSelection) return status(invalidSelection);
    if (
      files.some(
        (file) =>
          !file.name.trim() ||
          file.name.trim() !== file.name ||
          file.name === '.' ||
          file.name === '..' ||
          encoder.encode(file.name).length > 240 ||
          /[\/\\:\p{Cc}\p{Cf}]/u.test(file.name),
      )
    )
      return status('Измените имя файла: без служебных символов, до 240 байт');
    if (Array.from(password).length > config.max_password_characters || /[\p{Cs}]/u.test(password))
      return status(`Пароль должен содержать до ${config.max_password_characters} символов`);
    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-Safelink-Encryption': ENCRYPTION,
      'X-Expires-In': document.querySelector('#ttl').value,
    };
    form.querySelectorAll('fieldset').forEach((fieldset) => {
      fieldset.disabled = true;
    });
    status('Шифрование файла в браузере...');
    try {
      const encrypted = await encryptFiles(files, password, config.max_file_size);
      const recovery = password ? await createRecovery(encrypted.fragment, password) : null;
      if (recovery) {
        headers['X-Recovery-ID'] = recovery.id;
        headers['X-Recovery-Capsule'] = recovery.capsule;
      }
      status('Загрузка зашифрованного файла...');
      const created = await (
        await request('/api/v1/files', { method: 'POST', headers, body: encrypted.body })
      ).json();
      document.querySelector('#password').value = '';
      created.recovery_code = recovery?.code;
      created.share_url += encrypted.fragment;
      created.file = {
        ...created.file,
        name: files[0].name,
        files: files.length > 1 ? files : undefined,
        size: total,
        password_protected: Boolean(password),
      };
      share(created);
    } catch (error) {
      report(error);
    } finally {
      if (form.isConnected)
        form.querySelectorAll('fieldset').forEach((fieldset) => {
          fieldset.disabled = false;
        });
    }
  });
  await load();
}
function share(created) {
  show('share');
  details(created.file);
  const link = document.querySelector('#link');
  link.value = created.share_url;
  link.addEventListener('click', () => link.select());
  try {
    const qr = qrcode(0, 'M');
    qr.addData(created.share_url);
    qr.make();
    const canvas = document.querySelector('#qr-code');
    const cells = qr.getModuleCount();
    const scale = 4;
    canvas.width = canvas.height = (cells + 8) * scale;
    const context = canvas.getContext('2d');
    context.fillStyle = 'white';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = 'black';
    for (let row = 0; row < cells; row++)
      for (let column = 0; column < cells; column++)
        if (qr.isDark(row, column))
          context.fillRect((column + 4) * scale, (row + 4) * scale, scale, scale);
  } catch {
    document.querySelector('#qr-code').parentElement.hidden = true;
    status('QR-код недоступен. Скопируйте ссылку.');
  }
  if (created.recovery_code) {
    document.querySelector('#code-available').hidden = false;
    document.querySelector('#code-unavailable').hidden = true;
    const code = document.querySelector('#recovery-code');
    code.value = created.recovery_code;
    code.onclick = () => code.select();
    document.querySelector('#copy-code').onclick = async () => {
      try {
        await navigator.clipboard.writeText(code.value);
        status('Код скопирован');
      } catch {
        code.focus();
        code.select();
        status('Скопируйте выделенный код вручную');
      }
    };
  }
  if (created.file.password_protected) {
    const note = document.createElement('p');
    note.textContent = 'Передайте пароль отдельно от ссылки.';
    document.querySelector('.actions').after(note);
  }
  document.querySelector('#copy').onclick = async () => {
    try {
      await navigator.clipboard.writeText(link.value);
      status('Ссылка скопирована');
    } catch {
      link.focus();
      link.select();
      status('Скопируйте выделенную ссылку вручную');
    }
  };
  document.querySelector('#delete').onclick = async (event) => {
    event.target.disabled = true;
    try {
      await request(endpoint(created.file.id), {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${created.delete_token}` },
      });
      created.delete_token = '';
      show('deleted');
    } catch (error) {
      report(error);
      event.target.disabled = false;
    }
  };
}
function saveFile(file) {
  const url = URL.createObjectURL(file.body);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = file.name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  status('Файл передан браузеру для сохранения');
}
async function recipient(id, initialPassword = '') {
  show('loading');
  status('Загрузка...');
  try {
    const file = await (await request(endpoint(id))).json();
    if (file.encryption !== ENCRYPTION) {
      if (location.hash || file.encryption !== 'server_side_aes_256_gcm')
        throw { code: 'encryption_mismatch' };
      legacyRecipient(id, file);
      return;
    }
    const fragment = location.hash;
    const link = parseLink(fragment);
    link.bytes.fill(0);
    show('download');
    const form = document.querySelector('#download');
    const password = document.querySelector('#password');
    password.value = initialPassword;
    initialPassword = '';
    const passwordRow = document.querySelector('#password-row');
    const unlockActions = document.querySelector('#unlock-actions');
    const intro = document.querySelector('#download-intro');
    const button = document.querySelector('#save');
    const cancelRow = document.querySelector('#cancel-row');
    const saveAll = document.querySelector('#save-all');
    passwordRow.hidden = unlockActions.hidden = !link.protected;
    password.required = link.protected;
    if (link.protected) intro.textContent = 'Введите пароль от отправителя.';
    let controller,
      ciphertext,
      decrypted,
      working = false;
    function busy(value) {
      working = value;
      form.querySelectorAll('button[type="submit"]').forEach((control) => {
        control.disabled = value;
      });
      passwordRow.disabled = unlockActions.disabled = value;
      app.setAttribute('aria-busy', String(value));
    }
    busy(true);
    const limits = await (await request('/api/v1/config')).json();
    async function open(signal) {
      if (!ciphertext) {
        status('Получение зашифрованного файла...');
        const response = await request(endpoint(id) + '/download', { signal });
        if (file.size > limits.max_ciphertext_size) throw { code: 'decryption_failed' };
        ciphertext = await response.blob();
        if (ciphertext.size !== file.size) {
          ciphertext = null;
          throw { code: 'decryption_failed' };
        }
      }
      status('Расшифрование в браузере...');
      const result = await decryptFile(ciphertext, fragment, password.value, limits.max_file_size);
      if (signal.aborted) throw new DOMException('aborted', 'AbortError');
      await request(endpoint(id), { signal });
      decrypted = result;
      ciphertext = null;
      password.value = '';
      password.required = false;
      passwordRow.hidden = unlockActions.hidden = true;
      document.querySelector('#other-link').hidden = true;
      intro.hidden = true;
      const files = result.files || [result];
      const summary = document.querySelector('#transfer-details');
      summary.replaceChildren();
      for (const [label, value] of [
        ['Общий размер:', formatSize(result.size)],
        ['Срок доступа:', new Date(file.expires_at).toLocaleString('ru-RU')],
      ]) {
        const row = document.createElement('div');
        const title = document.createElement('dt');
        const content = document.createElement('dd');
        title.textContent = label;
        content.textContent = value;
        row.append(title, content);
        summary.append(row);
      }
      const list = document.querySelector('#download-files');
      list.replaceChildren();
      files.forEach((entry, index) => {
        const row = document.createElement('li');
        const name = document.createElement('span');
        name.className = 'filename';
        name.textContent = entry.name;
        const size = document.createElement('span');
        size.textContent = formatSize(entry.size);
        const save = result.files ? document.createElement('button') : button;
        save.type = 'submit';
        save.disabled = working;
        save.hidden = false;
        if (result.files) save.dataset.fileIndex = String(index);
        save.textContent = 'Скачать';
        save.setAttribute('aria-label', `Скачать: ${entry.name}`);
        row.append(name, size, save);
        list.append(row);
      });
      button.hidden = Boolean(result.files);
      document.querySelector('#transfer-summary').hidden = false;
      document.querySelector('#files-fieldset').hidden = false;
      document.querySelector('#archive-fieldset').hidden = !result.files;
      saveAll.hidden = !result.files;
      status('');
    }
    document.querySelector('#cancel').onclick = () => controller?.abort();
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (working) return;
      busy(true);
      controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 180000);
      cancelRow.hidden = false;
      try {
        // Recheck expiry/revocation even when plaintext is cached in this page.
        await request(endpoint(id), { signal: controller.signal });
        if (!decrypted) {
          await open(controller.signal);
          return;
        }
        if (decrypted.files && event.submitter === saveAll) {
          status('Подготовка архива...');
          const archive = await archiveFiles(decrypted.files, controller.signal);
          await request(endpoint(id), { signal: controller.signal });
          saveFile(archive);
        } else if (decrypted.files) {
          const index = event.submitter?.dataset.fileIndex;
          if (index !== undefined && decrypted.files[Number(index)])
            saveFile(decrypted.files[Number(index)]);
          else status('Выберите файл для скачивания');
        } else saveFile(decrypted);
      } catch (error) {
        report(error);
      } finally {
        clearTimeout(timeout);
        busy(false);
        cancelRow.hidden = true;
      }
    };
    if (!link.protected) {
      controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 180000);
      cancelRow.hidden = false;
      try {
        await open(controller.signal);
      } finally {
        clearTimeout(timeout);
        busy(false);
        cancelRow.hidden = true;
      }
    } else {
      busy(false);
      status('');
      if (password.value) form.requestSubmit();
      else password.focus();
    }
  } catch (error) {
    app.setAttribute('aria-busy', 'false');
    report(error);
    if (
      error.status !== 404 &&
      error.code !== 'invalid_link' &&
      error.code !== 'encryption_mismatch'
    ) {
      const button = document.createElement('button');
      button.textContent = 'Повторить';
      button.onclick = () => recipient(id);
      app.append(button);
    }
  }
}
// Existing server-encrypted files remain readable; new uploads cannot use this format.
function legacyRecipient(id, file) {
  show('legacy-download');
  document.querySelector('#legacy-note').hidden = false;
  document.querySelector('#legacy-note').textContent =
    'Этот файл загружен до перехода на сквозное шифрование. Он расшифровывается сервером.';
  details(file);
  const password = document.querySelector('#password');
  document.querySelector('#password-row').hidden = !file.password_protected;
  password.required = file.password_protected;
  const form = document.querySelector('#download'),
    button = form.querySelector('button');
  let token = '';
  if (file.password_protected) button.textContent = 'Просмотреть';
  form.onsubmit = async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      if (file.password_protected && !token) {
        const access = await (
          await request(endpoint(id) + '/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: password.value }),
          })
        ).json();
        token = access.token;
        password.value = '';
        password.required = false;
        document.querySelector('#password-row').hidden = true;
        button.textContent = 'Скачать файл';
        status('');
        return;
      }
      const response = await request(endpoint(id) + '/download', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      const body = await response.blob();
      if (body.size !== file.size) throw new Error('incomplete download');
      saveFile({ name: file.name, body });
    } catch (error) {
      report(error);
    } finally {
      button.disabled = false;
    }
  };
}
if (location.pathname === '/') {
  if (location.hash === '#receive') receive();
  else home();
  window.addEventListener('hashchange', () => location.reload());
} else {
  const match = /^\/f\/([A-Za-z0-9_-]{32})$/.exec(location.pathname);
  if (match) recipient(match[1]);
  else show('not-found');
}
window.addEventListener('pageshow', (event) => {
  if (event.persisted) location.reload();
});
