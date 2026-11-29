> Historical report for the previous server-encrypted architecture. Current behavior and checks: README.md and docs/E2EE.md. Previous scanning instructions no longer apply.

# Verification report

Date: 2026-11-27 (Europe/Moscow). Local implementation in `/Users/vexner/dev/safelink`.

## Completed

- `make check`: gofmt clean, `go vet ./...`, `go test -race ./...` passed on Go 1.27.4 darwin/arm64.
- `make build`: standalone CGO-disabled Go binary built successfully.
- `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`: **No vulnerabilities found** after raising the project requirement to Go 1.27.4. The initial installed Go 1.27.1 produced standard-library findings; it is no longer used for this module.
- Crypto tests cover empty/exact-chunk/multiple-chunk round trips, wrong password, wrong ID, tampering, truncation, trailing data, reordered frames, output size and token integrity.
- Repository tests cover process locking, private volume, persistence, quota reclamation, expiry, traversal rejection and key/volume identity matching.
- Application and HTTP tests cover binary sharing, protected access, wrong password, token/file expiry, cross-file grants, revocation, metadata secrecy, size/name/password/origin validation, Unicode passwords, operation limits, cancellation, failed scanners and altered blobs.
- A real local HTTP process accepted a protected 200000-byte random file, unlocked and downloaded identical bytes, stored encrypted content, survived restart with the same access grant and rejected downloads after revocation. A different master key was rejected at startup. Test processes and temporary data were removed.
- Docker runtime and scanner targets built successfully on Linux/arm64. The final default runtime is non-root, excludes ClamAV, and has a 0700 data directory owned by UID 65532. Base images are pinned to the digests used in these builds.
- Default Docker runtime was started with a new named persistent volume, read-only root filesystem, UID 65532 and dropped capabilities. Health and upload succeeded. An initial empty-directory COPY mode mismatch (0755 instead of 0700) was fixed by explicitly creating/chmodding the runtime directory before switching user. Temporary test containers and volumes were removed.
- Real ClamAV 1.4.7 ran in a read-only, non-root, capabilities-dropped container with a private writable data mount. It accepted a harmless payload as clean and rejected a payload matching a custom test hash signature with HTTP 422. This verifies integration, not official signature freshness or coverage.
- Real integration exposed ClamAV's zero-exit/stderr-error case when no writable scan scratch existed. The adapter now uses private per-scan scratch, explicit scan limits and rejects stderr diagnostics; a regression test verifies zero-exit error rejection.
- OpenAPI YAML parsed successfully; six paths, seven operations, bearer security schemes and documented DTOs checked.

## Boundaries

No public deployment or independent penetration/cryptographic audit was performed. A real official ClamAV signature feed was not downloaded; production must provision and update it. TLS termination, edge abuse controls and backup/restore operation remain deployment responsibilities. The backend is intentionally single-process/local-disk. The current frontend serves `/` and `/f/{id}`; browser verification is in `tests/e2e/browser.test.js`.

Commits use Conventional Commits; author and committer are exclusively `vexner67 <vexner67@gmail.com>`. No coauthor trailers. Commits are local; no GitHub push or deployment has been performed.
