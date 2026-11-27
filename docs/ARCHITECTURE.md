# Architecture

Dependencies point inward: `cmd` wires adapters to application ports; HTTP and disk adapters call the application/domain; domain imports only the standard library.

## Upload

Validate metadata → acquire bounded operation slot → quarantine and scan when required (otherwise stream directly) → random file key → encrypt to private temporary blob → reserve quota/count/ID → transfer ciphertext ownership by rename into hidden pending directory → persist metadata → fsync → atomic rename → return link and deletion capability. Failure before publication removes temporary files. A crash leaves private staging/pending directories, removed on next startup.

## Download

Check metadata/expiry → unwrap public key or validate encrypted access grant → decrypt all frames into bounded private temporary file → verify exact size, terminator, expiry and continued presence → set attachment headers → copy response → remove plaintext and release operation slot. The slot remains held during a slow client transfer.

## Revocation

Constant-time compare deletion-secret hash → rename entire file directory to hidden tombstone → fsync directory → remove tombstone → reclaim logical quota. Startup removes incomplete tombstones. There is no persistent token table; checking file presence makes old grants unusable for new requests.

## Storage contract

Each visible `files/{random-id}/` has `metadata.json` and encrypted `blob`. Metadata contains envelope, salt, deletion hash and public fields. Private `staging/` contains operation temporaries. `key-id` holds only SHA-256 of the high-entropy master key; `.lock` enforces one owner. Do not modify contents while the service runs. Back up a stopped volume for a coherent snapshot, preserving permissions, and keep its original master key separately.

Persistent quota counts ciphertext bytes and file count. Temporary data is separately bounded by file-size × active-operation limits, including ClamAV scratch space under its explicit max-file/max-scan limits. HTTP's read/write timeouts bound network transfers. The limiter holds at most 10000 one-minute buckets. A bounded metadata index is rebuilt at startup and maintained under an RWMutex. Cleanup snapshots expired IDs without rereading metadata files. Bulk copying and file sync occur outside the index lock; quota/count/ID reservations prevent concurrent oversubscription. Short publication and deletion metadata operations still serialize. Use a database/object store if local-disk bounds become unsuitable.

The embedded client implements `/` upload and `/f/{id}` metadata, unlock and download states. Upload password is percent-encoded in a header over TLS; unlock uses JSON; access/deletion tokens use Authorization, never URLs. Tokens remain in transient client state. User filenames use textContent, shared links use input.value and downloads keep the original filename. No runtime CDN, framework, analytics, localStorage or sessionStorage is used.


