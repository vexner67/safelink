# Security

Do not post keys, full share links, passwords, deletion tokens or exploitable details in public issues.

## New end-to-end encrypted files

The official browser client encrypts file contents, original filename and original size with a fresh random 256-bit AES-GCM key and 96-bit nonce. It authenticates the complete encrypted payload before making plaintext available for saving. Encryption keys are placed only in URL fragments, never API paths, query parameters, headers or request bodies. For short-code access, the browser may also store a password-encrypted copy of the protected fragment on the server; plaintext fragments and unwrapped keys are never submitted. See `docs/E2EE.md` for the versioned capsule format and offline guessing limits. Optional passwords encrypt the file key locally using PBKDF2-HMAC-SHA256 (600000 iterations, random 16-byte salt) and AES-GCM with a separate nonce and domain-separated additional authenticated data.

The server stores and returns opaque ciphertext. It cannot validate that a malicious uploader actually encrypted a container, determine its true contents, inspect malware or authenticate its sender. Version markers and ciphertext limits are structural safeguards, not proof of encryption or harmless content. No file type is executed, unpacked, previewed or served inline. Recipients must trust the sender and use their device's protections.

The server retains ciphertext length, opaque random ID, creation/expiry times and a hash of a separate deletion capability. IP addresses, timing and browser access remain visible to infrastructure. Client-side encryption does not hide traffic patterns or provide sender authentication.

## Browser trust and secrets

Browser code and the recipient's device must be trusted. A compromised origin can deliver modified JavaScript that steals a key or plaintext, even if the normal application never sends them. XSS, malicious extensions, clipboard/history access and compromised endpoints are outside the confidentiality guarantee. E2EE protects stored file contents from a storage-only compromise; it does not make a compromised web application safe. HTTPS remains mandatory publicly.

Full links contain access secrets. Browser history, clipboard and anyone receiving a full link may hold those secrets. Share passwords separately. Weak passwords permit offline guessing against the wrapped key without server rate limits. Lost keys/passwords cannot be recovered. No keys, passwords or plaintext are deliberately written to localStorage/sessionStorage, logs or server storage. JavaScript cannot guarantee erasure of every runtime/browser copy.

Native Web Crypto supplies AES-GCM and PBKDF2; no custom cipher implementation or runtime third-party cryptography script is used. The application container format and key-delivery scheme have tests but no independent cryptographic audit. Files are buffered in browser memory, sometimes in multiple copies; set conservative limits for supported devices.

## Server and storage boundaries

The OS, service process and disk repository enforce availability, deletion and retention. The private data directory uses 0700 and files use 0600; a single-process lock prevents competing owners. Staging and atomic publication/tombstone deletion preserve crash recovery. Size, file count, ciphertext quota, TTL, concurrency, request timeouts, origin checks and bounded rate limits remain enforced. Deletion secrets are compared via SHA-256 and constant-time comparison.

The document uses a restrictive same-origin CSP without inline/eval scripts or third-party resources; the API has a separate sandbox policy. Filenames are decoded only after authentication, validated and inserted via textContent. Downloaded originals use a Blob attachment. Ciphertext responses use application/octet-stream, attachment and nosniff. Referrer-Policy is no-referrer; service logs omit secrets and filenames.

Already downloaded data cannot be recalled. An in-progress transfer may finish after deletion. Browser-cached plaintext is rechecked against file availability before a new save, but recipients can retain their own copies. Retention/deletion cannot prevent redistribution.

## Compatibility with older data

Previously uploaded server-encrypted files keep their original format and access rules. They are explicitly identified in the UI and are not described as E2EE. Their server-held master key remains necessary, and startup checks its fingerprint against the existing volume. Losing that key may make old files unreadable. The old authenticated frame format, full verification before download, password envelopes and short-lived grants remain for reads only. New HTTP uploads cannot use that format.

## Operations

Use TLS termination, body/time/concurrency limits, private volumes, backups, abuse handling and a restrictive network configuration. Never log full share URLs or authorization headers. No antivirus service, database updater or bypass flag is part of this application. Keep runtime images, Go and browsers updated. No independent penetration test or security certification has been performed.
