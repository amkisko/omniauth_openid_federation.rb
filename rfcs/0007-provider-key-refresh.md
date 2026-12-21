# RFC 0007: Provider key refresh

- Type: Standards Track
- Status: Draft
- Created: 2026-12-19
- Author: Andrei Makarov
- Relates: RFC 0004, RFC 0005

## Summary

Keep provider key refresh consistent with the key source selected for verification. Give callers of `rotate_jwks` the failure when an advertised signed source cannot be refreshed.

## Motivation

A background refresh could return keys from a plain endpoint after the advertised signed endpoint failed. The caller saw success while the requested signed entry remained empty. Cache hits could also outlive the signed response or use a different set of verification keys.

## Guide-level explanation

Call `OmniauthOpenidFederation.rotate_jwks(uri, entity_statement_path: path)` with the provider's statement. Handle `FetchError` and `ValidationError` in the job. A successful response represents the selected source. When there is no signed endpoint, the job refreshes the standard URI used by the strategy.

## Reference-level explanation

When the statement advertises a signed URI, request that URI and verify its response with the statement keys. A failed refresh MUST propagate the failure without trying the standard URI. A forced refresh bypasses the selected entry. A failed statement parse MUST propagate.

The provider cache MUST bind a response to the fetch mode, URI and supplied verifier set. A custom storage key still requires a matching scope. Cache helpers for the standard fetcher accept an optional `entity_jwks:` for scoped lookup and deletion. A consumer MUST refresh at the earliest applicable signed expiry, writer TTL or reader TTL, measured from the original fetch for both TTLs. An omitted limit imposes no deadline. Reject cache entries from a future clock reading. Cache the successful result of the configured single key-related retry.

### Overlapping refreshes

Each miss or forced refresh registers a unique generation before contacting the provider. The registration order at the cache determines which response may be reused. All transport and key-related retries belong to the same generation. Return each validated response to its original requester. A subsequent reader MUST accept only the result matching the current generation, verifier scope and lifetime. Explicit invalidation removes eligibility for all earlier requests. A failed newest request leaves a miss.

For read/write adapters, use one registration and one result per storage slot. A late writer checks ownership before publishing. If a separate worker starts and publishes between that check and the result write, readers MUST treat the mismatch as a miss. This costs a fresh fetch. It prevents serving an obsolete response even on adapters without conditional writes. The store must provide coherent reads and atomic replacement of individual items across participating workers.

For a local Rails FileStore with directory locking, use an exclusive lock for each registration, publication and invalidation. Grouped reads share a lock with other readers and exclude writers because a read can remove expired files. If directory locking is unavailable, keep the portable two-slot checks. Keep provider IO outside the lock. A reader observing a mismatched pair may take one further snapshot. Apply the same generation, scope and lifetime checks to that snapshot. Never accept a result on the strength of the first observation alone.

A custom adapter may implement `write_jwks_if_current(key, expected, value, expires_in:)`. In that case the registration and response share a single key. Atomically replace the entry and set its lifetime only if the stored string equals expected. A mismatch or missing key MUST leave the slot unchanged. Never fall back to an unconditional write after a rejected replacement. All workers sharing a cache should use the same adapter contract.

## Security considerations

A hit assumes trusted cache storage. A scope comparison cannot authenticate data written by another principal. A configured statement path still requires the host's trust decision. This change keeps the existing signed response formats.

## Drawbacks

A signed endpoint outage becomes visible to callers that previously received a plain key set. Upgrades start with cold default entries. Retire old entries after old readers stop. Use separate custom slots during a rolling upgrade.

## Rationale and alternatives

Trying an unrelated endpoint hides a failed refresh. Deleting all entries for the URI on every miss discards valid results under independent verifier sets.

## Prior art

[RFC 0004](0004-trust-chain-and-entity-statements.md) covers cache identity. [OpenID Federation section 5.2.1](https://openid.net/specs/openid-federation-1_0-final.html#section-5.2.1) describes signed set expiry. The failure behavior here is a library decision.

## Unresolved questions

How should deployments coordinate a change in adapter capabilities without starting a cold cache?
