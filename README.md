# SafeLink

## Run

Managed deployment requires Docker Compose. Native builds require Go 1.27.4+ on Linux/macOS and a private local filesystem; there are no external Go module dependencies.

```sh
# Generate ONCE. Store in a secret manager; keep it for restarts and backups.
export SAFELINK_MASTER_KEY="$(openssl rand -base64 32)"
docker compose up --build --wait
```

Default: `http://localhost:8080`. Compose starts the backend and a private ClamAV/FreshClam sidecar, storing data and signatures in separate volumes. Antivirus readiness is required before the backend starts. For a native Go process configure `SAFELINK_CLAMD_SOCKET`; only isolated development may explicitly set `SAFELINK_ALLOW_UNSCANNED=true`. `data/` is created privately for native runs. Never regenerate the key for an existing volume: startup checks the fingerprint and fails if the key differs. Password-protected blobs are wrapped by the password-derived key; public blobs and all access tokens depend on the master key. Losing that key prevents normal service operation. Keep it separate from data backups.

```sh
curl --fail http://localhost:8080/healthz
curl --fail http://localhost:8080/api/v1/config
curl --fail -X POST http://localhost:8080/api/v1/files \
  -H 'Content-Type: application/octet-stream' \
  -H 'X-File-Name: example.zip' \
  -H 'X-Expires-In: 3600' \
  --data-binary @example.zip
```

The response includes `file.id`, `share_url` and `delete_token`. Save the deletion token: it is returned only once. Anyone possessing the public link can read the original name, size, expiry, scan status and protection flag.

```sh
# Unprotected download:
curl --fail http://localhost:8080/api/v1/files/FILE_ID/download -o downloaded.bin
# Protected unlock; send {"password":"..."} from a private JSON file:
curl --fail -X POST http://localhost:8080/api/v1/files/FILE_ID/unlock \
  -H 'Content-Type: application/json' --data-binary @unlock.json
# Download with the returned token in Authorization: Bearer TOKEN.
# Revoke with DELETE /api/v1/files/FILE_ID and the deletion token in that header.
```

## API

Full machine-readable contract: [docs/openapi.yaml](docs/openapi.yaml). Upload is a raw request body, not multipart. Encode `X-File-Name` with percent encoding for non-ASCII filenames (JavaScript `encodeURIComponent`). Empty files are accepted. No extension allowlist: the application never executes, previews or serves content inline. The antivirus may inspect and unpack supported containers inside private scratch space under scan limits. Downloads always use `application/octet-stream` and `Content-Disposition: attachment`.

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/healthz` | Process liveness |
| GET | `/readyz` | Scanner availability and signature freshness, 503 on failure |
| GET | `/api/v1/config` | Limits and encryption model |
| POST | `/api/v1/files` | Raw upload, optional password and TTL headers |
| GET | `/api/v1/files/{id}` | Public metadata |
| POST | `/api/v1/files/{id}/unlock` | JSON password, 5-minute bearer download token |
| GET | `/api/v1/files/{id}/download` | Verified download; bearer required when protected |
| DELETE | `/api/v1/files/{id}` | Revoke with bearer deletion secret |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `SAFELINK_MASTER_KEY` | required | Base64 random 32 bytes, persistent secret |
| `SAFELINK_ADDR` | `127.0.0.1:8080` | Listen address |
| `SAFELINK_PUBLIC_URL` | `http://localhost:8080` | Absolute origin; HTTPS required except loopback |
| `SAFELINK_DATA_DIR` | `data` | Private directory, mode 0700 |
| `SAFELINK_MAX_FILE_BYTES` | `104857600` | 100 MiB, configurable 1 byte–1 GiB |
| `SAFELINK_QUOTA_BYTES` | `10737418240` | Committed ciphertext quota, at least max file size |
| `SAFELINK_MAX_FILES` | `10000` | Count quota, including expired files until cleanup |
| `SAFELINK_CONCURRENCY` | `4` | Shared upload/unlock/download operation limit |
| `SAFELINK_ALLOW_UNSCANNED` | `false` | Explicit development-only opt-out; otherwise startup requires a scanner |
| `SAFELINK_CLAMSCAN` | unset | Legacy trusted executable mode; operator manages its database policy |
| `SAFELINK_CLAMD_SOCKET` | unset | Absolute Unix socket path for a persistent trusted clamd; mutually exclusive with CLAMSCAN |

Default TTL 24 hours, maximum 7 days, minimum 60 seconds. Expired links immediately return 404; physical cleanup runs at startup and every minute. Limits: 120 API requests/IP/minute, 10 uploads/IP/minute, 10 unlocks/IP/minute and 10 unlocks/file/minute. IPv6 grouped by /64. X-Forwarded-For is intentionally ignored; behind a proxy, enforce client-specific limits at the proxy since the backend sees its address. The in-memory limiter caps tracking at 10000 buckets and fails closed when full.

## Security and operation

See [SECURITY.md](SECURITY.md), [architecture](docs/ARCHITECTURE.md), and the [implementation plan](docs/IMPLEMENTATION_PLAN.md).

Server-side AES-256-GCM encryption, per-file random keys, authenticated frames with a mandatory terminator and frame index, password envelope PBKDF2-HMAC-SHA256 (600000 iterations, random 32-byte salt). The encrypted download is fully authenticated in a private temporary file **before** response bytes are sent. Metadata remains plaintext. This is **not end-to-end encryption**: the server receives file plaintext and passwords over TLS. No E2EE claim or automatically verified antivirus badge is appropriate.

ClamAV scans quarantine plaintext before publication. Compose provides the official pinned multi-arch ClamAV Debian image, genuine signed seed databases, FreshClam incremental updates/checks 24 times per day and private Unix-socket transport. Both processes run as UID/GID 65532 with a read-only root filesystem and no capabilities. Engine memory is limited to 4 GiB, backend to 256 MiB; Docker needs additional host/VM headroom. There is no published antivirus port.

Encrypted archives and scan-limit overflows are rejected. Unsupported contents still cannot be guaranteed clean; signature scanning never proves a file harmless. Existing files retain their original scan status and are not retroactively relabeled. Legacy clamscan mode still rejects any stderr diagnostic; its signature policy is operator-managed. See [antivirus operations](docs/ANTIVIRUS.md).

Only one process may own a volume (advisory flock). The disk adapter publishes metadata+blob atomically, syncs before success, and recovers pending uploads/tombstones on restart. No NFS/shared mounts or horizontal replicas. A filesystem error can leave an operation outcome uncertain; reconcile the volume before restarting after disk failure. Metadata corruption makes startup fail rather than silently discard user data.

Temporary plaintext uses 0600, storage directories 0700. Plan free disk for ciphertext quota **plus at least `concurrency × (3 × max_file_size + encryption overhead)`**, runtime/container overhead and recovery margin. Deleted temporary files are not securely erased. Use encrypted storage, restricted backups, no core dumps, swap policy and a dedicated service account. If a volume is full, the filesystem can reject operations before the logical quota.

## Container

```sh
docker compose up --build
```

Export the persistent master key first. Compose binds to loopback; put a TLS proxy in front for public access and set `SAFELINK_PUBLIC_URL`. `SAFELINK_PORT` changes the loopback port (8080 by default). Initial startup verifies/downloads official signatures and loads the engine, so wait for health checks. Persistent `antivirus-database` and `antivirus-socket` volumes are separate from `safelink-data`. Do not delete volumes during routine updates. `docker compose down` preserves volumes; `down -v` destroys them and is not an update procedure.

The backend runtime image remains small; the separate antivirus image contains the official engine and databases. The old Dockerfile `scanner` target remains a legacy/manual alternative. For the normal stack use Compose. Its supervisor restarts both ClamAV/FreshClam components if either exits, and graceful stop waits for children. Automatic database updates do not replace the need to update the pinned engine image for security releases.

## Verify and commit

```sh
make check
make build
```

```sh
npm ci
npx playwright install chromium
npm run format:check
npm test
make build
npm run test:e2e
```

## Performance and persistent scanning

See [optimization plan](docs/OPTIMIZATION_PLAN.md) and [measured results](docs/OPTIMIZATION_RESULTS.md). `make bench` repeats allocation/throughput benchmarks; `make load-check` runs an isolated loopback workload with sampled process RSS. These are development measurements, not production capacity certification.

Without a scanner, upload bytes are encrypted directly into a private ciphertext staging file. The disk repository reserves exact quota and transfers that file by atomic rename instead of copying it. Scanners retain plaintext quarantine. Metadata is loaded into a bounded in-memory index at startup; reducing MAX_FILES below the existing volume count fails startup and requires correcting the limit. Do not externally modify metadata while the process runs.

Compose already runs a persistent trusted clamd. For a custom external scanner, run it with [deploy/clamd.conf.example](deploy/clamd.conf.example), provision current signatures, create its private socket/scratch directories, and set `SAFELINK_CLAMD_SOCKET=/run/safelink-clamd/clamd.sock`. Clear `SAFELINK_CLAMSCAN` when using the scanner Docker image, which sets it by default. Mount the private Unix socket into the service container with permissions allowing the service account to connect. No TCP clamd transport is exposed by the adapter.

The daemon owns the scan policy: **AlertEncrypted yes** and **AlertExceedsMax yes** are required to preserve rejection of encrypted/unscannable content. Align StreamMaxLength, MaxFileSize and MaxScanSize with the application's upload limit. Keep signatures current and allow enough engine memory/scratch for concurrent scans. The client cannot infer the daemon's effective configuration; the daemon and its configuration are part of the trusted deployment. Missing socket, timeout, malformed response, stream-limit error or infection prevents publication. Clamscan remains supported as fallback but still loads its engine per process.


