# RFC 0008: Relying party key pair publication

- Type: Standards Track
- Status: Draft
- Created: 2026-12-19
- Author: Andrei Makarov
- Relates: RFC 0006, RFC 0007

## Summary

Publish signing and encryption keys as one generation for callers of RelyingPartyKeyStore. Keep the two existing PEM destinations on local filesystems. Use a single cache item for a pair.

## Motivation

A writer replacing the signing key first could fail before replacing the encryption key. Both keys would still parse. Neither parsing nor a successful write of one role establishes which pair was intended.

## Guide-level explanation

Capture one record with `record = store.load` for both roles. Separate calls may straddle a rotation. Coordinate a cutover with all writers and readers before using the new file protocol. Use a dedicated directory and stable paths for each pair.

Provision CacheStore with the current pair from the host's authoritative key store before switching consumers. Use a new prefix for a rolling migration. Stop old writers during cutover. Retire the two previous entries after old readers stop. A cold or evicted cache requires restoring both keys from the authoritative store. Generating new keys requires a coordinated rotation with the provider.

## Reference-level explanation

One load MUST return the two roles from one committed record or fail. Concurrent updates are ordered by publication. This does not order requests by start time or prevent a later writer from replacing a previous result. A failure reported after publication can mean the reply was lost. Reload before deciding how to recover.

CacheStore snapshots string buffers on either side of the host transform hooks. The host must keep any other returned objects immutable. CacheStore writes an ordered pair of independently transformed blobs to one `<prefix>:pair` entry using the configured lifetime. The adapter MUST support indivisible replacement and reads of that value. Eviction or a malformed entry MUST fail. The old signing_pem and encryption_pem entries are never used as a fallback.

FileStore uses a shared reader lock and an exclusive writer lock on the signing directory for cooperating processes on a local filesystem. For two distinct paths the encryption rename commits the change. Until that rename the previous signing state must be recoverable. A single shared path still uses one rename. A process stopping between renames must not make a mixed pair observable through load.

## Security considerations

Restrict directory access, including temporary and recovery files, to trusted processes. The cache remains plaintext by default. Keep the existing transform hooks or an encrypted backend for shared storage. All readers must participate. Direct PEM reads, changing paths, remote filesystems, uncoordinated writers, disk failure and power loss are outside the guarantee.

## Drawbacks

The cache layout requires a coordinated migration and capacity for both blobs in one entry. File updates in one signing directory serialize. Recovery may require write access after interruption.

## Rationale and alternatives

Two writes followed by verification leave a window for a mixed read. Restoring a previous cache value on failure can overwrite a concurrent successful writer. A single cache entry avoids both problems. Local file users still need the existing PEM names.

## Prior art

[RFC 0006](0006-federation-endpoint-and-keys.md) describes the published keys. [The earlier storage checks](../docs/issues/20261219120421_provider-key-lifecycle.md) document the remaining gap after preparing both values.

## Unresolved questions

Which host adapters need explicit item-size checks before migration?
