> Historical report for the previous server-encrypted architecture. Current behavior and checks: README.md and docs/E2EE.md. Previous scanning instructions no longer apply.

# SafeLink: план реализации

## 1. Границы версии


Одна инсталляция, один процесс, локальный приватный диск. Без пользователей, платежей, публичного листинга, предпросмотра файлов и горизонтального масштабирования. Все форматы допустимы в пределах лимита размера. Вирусный файл не публикуется при включённом сканировании.

## 2. Последовательность и критерии готовности

1. Зафиксировать этот план, модель угроз и API-контракт. Разделить domain, application и adapters; зависимости направлены внутрь. Коммит `docs: define implementation plan and security boundaries`.
2. Реализовать криптографический адаптер: случайный ключ файла, AES-256-GCM, уникальные nonce, отдельная оболочка ключа, PBKDF2-HMAC-SHA256 600000 итераций для парольной оболочки. Потоковый формат с аутентификацией порядка блоков и финального блока. Проверить неверный пароль, подмену, перестановку и усечение. Коммит `feat(crypto): add authenticated file encryption`.
3. Реализовать дисковое хранилище: атомарная публикация каталога blob+metadata, права 0700/0600, process lock, квота, очистка незавершённых загрузок при запуске, удаление истёкших файлов. Проверить перезапуск, квоту, конкурентные записи и удаление. Коммит `feat(storage): add durable private file repository`.
4. Реализовать прикладные сценарии: upload, metadata, unlock, download, revoke, expiry; интерфейсы repository, vault, scanner. Ограничить размер, TTL, пароль, имя, параллелизм и время работы. Парольный unlock выдаёт короткоживущий токен, содержащий зашифрованный ключ файла. Секрет удаления хранится только как SHA-256. Коммит `feat(files): implement secure sharing use cases`.
5. Реализовать HTTP: строгий ввод, body limits, постоянные коды ошибок без утечек, origin validation, security headers, IP rate limits с ограниченной памятью. Не доверять X-Forwarded-For. Настроить HTTP timeouts и graceful shutdown. Добавить интеграционные тесты по пользовательским сценариям. Коммит `feat(api): expose bounded file sharing endpoints`.
6. Добавить опциональный ClamAV через clamscan с таймаутом, без shell. Сбой или заражение закрывает загрузку. Когда сканер отключён, API честно сообщает not_scanned. Добавить Docker, compose, CI, описание API, запуск, резервное копирование, эксплуатационные ограничения. Коммит `build: add deployment and verification workflow`.
7. Выполнить gofmt, go vet, go test -race, сборку и HTTP smoke test с реальным процессом; проверить историю авторов и отсутствие секретов. Исправления коммитить отдельно по причине изменения.

## 3. Модель угроз и меры

- Перебор ссылок: 192 случайных бита; нет list API.
- Подбор пароля: дорогой KDF, лимит запросов по IP и файлу, глобальный предел параллельных операций.
- Подмена/усечение blob: AEAD каждого блока, счётчик блока и обязательное аутентифицированное окончание; полная проверка до выдачи скачивания.
- Path traversal/XSS: серверные ID для путей, проверенные имена, Content-Disposition attachment, application/octet-stream, nosniff, запрет кеширования.
- Исчерпание ресурсов: лимит файла, дисковая квота, ограниченные временные данные и операции, TTL, HTTP timeouts, ограниченная таблица rate limiting.
- Компрометация диска: зашифрованные blobs, master key вне data volume; метаданные открыты. Временный plaintext имеет права 0600 и удаляется; это не secure erase. Для production нужен зашифрованный диск, без swap/core dumps, с ограниченными backup.
- Подмена метаданных владельцем диска не входит в защиту от активного администратора. Сервер и его master key являются доверенными. Отзыв ссылки немедленно блокирует новые операции; уже открытая передача может завершиться.
- Вредоносные файлы: карантин до ClamAV, отсутствие исполнения/распаковки/предпросмотра. Отключённый сканер не даёт гарантии безопасности содержимого.
- Публичный анонимный сервис нуждается в reverse proxy с TLS, внешними лимитами трафика, abuse/takedown-процессом и мониторингом свободного диска. Встроенные лимиты не заменяют защиту от распределённого DoS.

## 4. Правила коммитов

Коммит создаётся после одного законченного, объяснимого изменения, которое можно проверить и откатить независимо. Тесты, подтверждающие изменение, входят в тот же коммит. Не делить механически по количеству строк или времени. Не объединять несвязанные исправления. Применяется Conventional Commits: type(scope): imperative description. Автор и коммитер только vexner67 <vexner67@gmail.com>, без Co-authored-by. Удалённая публикация не требуется для локальных коммитов.

## 5. Проверка

Crypto tamper/truncation/wrong-password; storage restart/quota/lock/expiry; API arbitrary binary/empty file/protected file/wrong password/token expiry/revoke/limits/origin/rate limiting/scanner failure; race detector; vet; build; живой smoke test. Реальные ClamAV и Docker проверяются только при наличии соответствующих runtime, отсутствие явно отмечается.

Источники: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html ; https://pkg.go.dev/crypto/cipher ; https://www.conventionalcommits.org/en/v1.0.0/

## Следующий утвержденный этап

