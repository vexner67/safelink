# Architecture

Dependencies point inward: `cmd` wires adapters to application ports; HTTP and disk adapters call the application/domain; domain imports only the standard library.

- `internal/domain`: file entity, envelope value, repository port, stable errors.
- `internal/app`: workflows, validation, token/file lifetime, operation gate; owns vault, scanner and temporary-file ports. No HTTP or disk layout knowledge.
- `internal/cryptobox`: standard-library cryptographic primitives and version-1 framing.
- `internal/storage`: single-owner disk repository and private temporary-file factory.
- `internal/scanner`: disabled scanner or trusted ClamAV process adapter.
- `internal/httpapi`: DTOs, status mapping, strict parsing, security headers, origin policy and bounded rate limiter.
- `internal/config`: validated environment configuration.
- `cmd/safelink`: process lifecycle, periodic cleanup, structured logging, dependency composition.

## Upload

Validate metadata → acquire bounded operation slot → spool bounded private plaintext → scan if configured → random file key → encrypt to private temporary blob → persist blob+metadata in hidden pending directory → fsync → atomic rename → return link and deletion capability. Failure before publication removes temporary files. A crash leaves private staging/pending directories, removed on next startup.

## Download

Check metadata/expiry → unwrap public key or validate encrypted access grant → decrypt all frames into bounded private temporary file → verify exact size, terminator, expiry and continued presence → set attachment headers → copy response → remove plaintext and release operation slot. The slot remains held during a slow client transfer.

## Revocation

Constant-time compare deletion-secret hash → rename entire file directory to hidden tombstone → fsync directory → remove tombstone → reclaim logical quota. Startup removes incomplete tombstones. There is no persistent token table; checking file presence makes old grants unusable for new requests.

## Storage contract

Each visible `files/{random-id}/` has `metadata.json` and encrypted `blob`. Metadata contains envelope, salt, deletion hash and public fields. Private `staging/` contains operation temporaries. `key-id` holds only SHA-256 of the high-entropy master key; `.lock` enforces one owner. Do not modify contents while the service runs. Back up a stopped volume for a coherent snapshot, preserving permissions, and keep its original master key separately.

Persistent quota counts ciphertext bytes and file count. Temporary data is separately bounded by file-size × active-operation limits, including ClamAV scratch space under its explicit max-file/max-scan limits. HTTP's read/write timeouts bound network transfers. The limiter holds at most 10000 one-minute buckets. Cleanup holds the repository mutex while scanning up to the configured maximum file count; use an indexed database and object store if these bounds become unsuitable.

