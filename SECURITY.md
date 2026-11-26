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


