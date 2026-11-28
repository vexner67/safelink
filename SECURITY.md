# Security

Do not post passwords, keys, deletion tokens, access tokens or exploitable live share links in public issues. Report vulnerabilities privately to the repository owner through an available private channel.

## Trust boundaries

All file types are opaque downloads. Filename controls reject path separators, control/format characters, invalid UTF-8 and oversized names. The application performs no MIME preview, archive expansion or content execution. The optional ClamAV engine may inspect and unpack supported containers inside private scratch space under configured scan limits. Antivirus is optional and fail-closed when enabled. A successful scan means the scanner returned no detection under its current signatures and configuration, not a proof of safety.

All uploads are encrypted at rest. Passwords derive wrapping keys; plaintext passwords and password-derived keys are never persisted. Public-file keys are wrapped with the master key; download tokens contain a file key encrypted with the master key, bound to a file ID and expiration. Links and deletion secrets contain 192 random bits. Metadata is not encrypted. Disk access permits offline password attacks on protected files; use high-entropy passwords and deliver them separately from links.

Frame encryption uses Go's standard-library AES-GCM with automatically generated random nonces. Frame AAD binds version, file ID, index and length. An authenticated zero-length terminator and exact EOF reject truncation/trailing data. Per-file keys prevent cross-file frame reuse. The custom framing protocol has tests but has **not received an independent cryptographic audit**; obtain one before using it for high-value sensitive data.

## Production checklist

- Deploy behind TLS; never expose a plaintext public listener. HTTP PUBLIC_URL is accepted only for loopback names, but binding and TLS routing remain operator responsibilities.
- Run a patched Go toolchain and container base; run govulncheck in CI. Pin verified image digests in your deployment after image validation.
- Use a private local encrypted volume, a dedicated unprivileged account, external secret storage and matching encrypted backups of the volume and key.
- Keep the data volume out of any web server document root. Do not share it with other users/processes. The adapter targets Linux/macOS local filesystems with flock and atomic rename.
- Provide disk monitoring, quota headroom, abuse response, edge rate limits, request size/time limits and log redaction.
- Keep ClamAV database current and configure its scanning limits. Protect against archives/encrypted payloads according to your content policy.
- Enable a restrictive outbound network policy; the runtime does not need outbound access. Provision scanner updates through your operator workflow.
- Test backup restore, key matching, cleanup and revocation. Application TTL deletion is not forensic secure erasure and does not purge independent backups.

## Limits

## Optimization invariants

The encrypted framing format, PBKDF2 cost and full authentication before download response bytes are unchanged. Crypto buffers are per operation and plaintext buffers are cleared, without global sensitive-data pools. Only an explicitly file-free scanner adapter may skip plaintext quarantine; the disabled scanner is the sole such adapter. Disk publication reserves quota/count/ID before staging adoption or reader copying, transfers ownership of a private completed ciphertext file and atomically publishes its metadata bundle. Cached metadata is privately copied on return and rebuilt from durable records at startup.

Persistent clamd is optional, local Unix-socket-only and trusted. Its effective configuration must enable encrypted-content and scan-limit alerts; the client cannot prove those settings remotely. See deploy/clamd.conf.example. A socket/deadline/protocol/infection failure rejects publication. No TCP plaintext scanning endpoint is provided.

## Managed antivirus deployment

Normal startup requires an antivirus configuration; `SAFELINK_ALLOW_UNSCANNED=true` is an explicit development-only escape hatch. Compose never enables it. The official ClamAV Debian image is digest-pinned, includes signed seed databases, and FreshClam verifies/downloads incremental official updates into a persistent private volume. Engine-image updates remain an operator responsibility.

Only the shared private Unix socket reaches the backend; no host antivirus port is published. Clamd and FreshClam are non-root, capability-free, share a 4 GiB memory limit and use bounded noexec scratch/tmp mounts. OfficialDatabaseOnly, AlertEncrypted and AlertExceedsMax are enabled. Readiness and per-upload checks require a parseable loaded official database version/date with age no more than seven days; future dates beyond 24 hours fail closed. Background self-check/reload and hourly FreshClam checks keep the engine current when upstream/network availability permits. Failed updates never silently disable scanning.

On scanner outage/stale data, readiness returns 503 and uploads are rejected before body processing. Already stored files remain available with their original scan status. `clean` records the scan result at upload time, not a permanent guarantee or a retroactive rescan against every future signature.


