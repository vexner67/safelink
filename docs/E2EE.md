# Browser encryption v1

New uploads use `e2ee_aes_256_gcm_v1`. The browser uses standard Web Crypto AES-256-GCM with 128-bit authentication tags. The design is versioned and tested; it is not independently audited.

## File container

`SLENC001` (8 ASCII bytes) || random nonce (12 bytes) || AES-GCM ciphertext and tag.

AES-GCM additional authenticated data is the exact eight-byte magic. Plaintext inside the cipher is:

uint32 big-endian JSON byte length || UTF-8 JSON `{ "name": string, "size": integer }` || original file bytes.

For multiple files the authenticated JSON is `{ "files": [{ "name": string, "size": integer }, ...] }`, followed by the concatenated file bytes in manifest order. Single-file records retain their original format. A transfer holds 1–10 files with a combined original size of at most 100 MiB (or the lower server-configured limit). Duplicate names and empty files are allowed. JSON is bounded at 8192 bytes. Filenames must be nonempty, trimmed, at most 240 UTF-8 bytes, without path separators, colon, control/format characters or unpaired surrogates. Size is a nonnegative safe integer, bounded by the client limit and checked against the authenticated remaining bytes. The whole ciphertext must authenticate before any Blob download is triggered. A fresh key and nonce are generated for every upload.

## Key links

Unprotected: `#v=1&k=<base64url(random 32-byte key)>`.

Password-protected: `#v=1&p=<base64url(salt || nonce || encrypted file key and tag)>`.

The protected form contains a 16-byte random salt, 12-byte random nonce and 48-byte encrypted key plus tag. PBKDF2-HMAC-SHA256 with 600000 iterations derives a 256-bit wrapping key from the exact UTF-8 password (1–32 Unicode characters, no normalization). Wrapping AES-GCM uses additional authenticated data `safelink/key/v1`. Binary values use canonical unpadded base64url. Duplicated, unsupported or malformed fragment parameters are rejected.

URL fragments are not sent in HTTP. The server returns a share URL without a fragment; the client appends the raw or password-protected key. Passwords are never sent to the E2EE API. Key loss means loss of access. Weak passwords permit offline guessing. Possession of the complete unprotected link grants access.

## Transport and persistence

Upload requires `Content-Type: application/octet-stream` and `X-Safelink-Encryption: e2ee_aes_256_gcm_v1`; plaintext filename/password headers are rejected. API and stored metadata expose only opaque ID, ciphertext size, creation/expiry timestamps and encryption mode. The deletion token is independent and is hashed in stored metadata. A random ID is 24 bytes encoded as 32 base64url characters.

The server checks container magic, minimum size and ciphertext cap, then atomically stores the exact received bytes. It cannot authenticate or inspect encrypted contents. A malicious client can upload arbitrary data with the required marker; no server security claim relies on that marker being genuine encryption. Ciphertext cap is configured plaintext limit plus 16384 bytes. Quota counts actual ciphertext bytes.

Downloads return ciphertext with a generic attachment filename. The browser gets original name/size only after decrypting. Unprotected links decrypt on page load for metadata display; password-protected links decrypt after password submission through the Preview action. Successful password submission only reveals file information and download controls; it never starts a save. Saving a file or ZIP requires a separate download action. After authentication of the entire transfer, multiple files can be saved individually or together as an uncompressed ZIP built only in the browser. ZIP entry names are made unique with numeric suffixes when original names repeat. No plaintext archive is uploaded. File expiry/revocation is checked before every save. Full links remain in browser history; keys are not put in persistent application storage.

## Legacy compatibility

Old server-encrypted files remain readable using the existing master key and authenticated frame format. `/unlock` exists only for these old files and rejects E2EE records. The UI states explicitly that old files are decrypted by the server. A URL containing an E2EE fragment must never fall back to a legacy password form based on server metadata; a mode mismatch is rejected. No automatic conversion is claimed. Upload through the new client to create a new E2EE copy.

## Limits and validation

The full transfer is buffered for Web Crypto and authenticated before saving. Peak memory can exceed several times the file size; the combined original-file limit is 100 MiB. This version does not implement streaming authenticated browser encryption. HTTPS and a trusted delivered client are required; a compromised origin can replace the JavaScript. The scheme does not authenticate the sender, prevent redistribution or scan malware.

Tests exercise byte-exact protected/unprotected transfers, ciphertext and nonce modification, truncation, appended data, wrong keys/passwords, malformed links, zero-byte files, server metadata secrecy and old-file compatibility. See `tests/frontend/crypto.test.js`, `tests/e2e/browser.test.js` and Go tests.

References: [Web Crypto AES-GCM](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/encrypt), [AES-GCM nonce requirements](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams), [PBKDF2 deriveKey](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey), [OWASP password work factors](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
