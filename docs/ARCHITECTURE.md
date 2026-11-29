# Architecture

Dependencies point inward: cmd composes adapters; HTTP and disk adapters call application/domain ports. Go has no external module dependencies. Browser crypto uses native Web Crypto.

## New uploads

Browser: choose file → random file key → encrypt name, size and contents → optionally password-wrap the key → upload ciphertext → append key only to the URL fragment.

Server: validate mode and container limits → acquire bounded operation slot → copy opaque ciphertext into a private staging file → reserve exact quota/count → atomically publish ciphertext and metadata → return link ID and independent deletion capability. Failure removes staging. Startup removes incomplete staging and tombstones.

## New downloads

Server: validate existence and expiry → acquire operation slot → read ciphertext into bounded private temporary file → check exact ciphertext size and continued presence → serve generic attachment → remove temporary file and release slot. No decryption key is needed.

Browser: read local URL fragment → obtain ciphertext → locally unwrap key if password-protected → authenticate/decrypt entire container → validate encrypted metadata/size → display original name and offer Blob attachment. Availability is rechecked before a subsequent save. Completed downloads cannot be recalled.

## Legacy files

The existing vault, authenticated framing, master-key fingerprint, password unlock and grants remain only for reads of records without client_encrypted=true. They preserve existing user data. New uploads always use the E2EE mode; the API rejects plaintext filename and password headers. A pure E2EE store needs no master key.

## Storage

Each files/{random-id}/ contains metadata.json and blob. New metadata has client_encrypted=true, ciphertext size and creation/expiry times, empty key envelope/name, and SHA-256 of the deletion capability. New blob bytes are exactly the browser ciphertext. Legacy records retain their old fields. No content transformation or scanning occurs.

The disk adapter bounds file count and ciphertext quota, indexes private metadata copies, serializes publication/deletion, fsyncs bundles and uses tombstones for crash recovery. Deletion compares capability hashes in constant time. One process owns a private local volume; use a database/object store for multi-process operation. HTTP/body/time/concurrency/rate limits remain server responsibilities.
