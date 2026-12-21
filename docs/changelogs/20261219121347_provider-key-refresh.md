# Provider key refresh

## Participants

Andrei Makarov (@amkisko)

## Decisions

Follow the [RFC-0007 draft](../../rfcs/0007-provider-key-refresh.md) when selecting the provider key source. Keep support for single-key JSON responses.

## Effects

When the statement advertises signed_jwks_uri, rotate_jwks propagates a failed signed refresh. Otherwise it refreshes the standard URI used by the strategy. A successful key-related retry supplies the cached result.

Limit reuse to the earliest of signed expiry, the writer's local TTL and the reader's local TTL. Both TTLs start at the original fetch. A nil cache_ttl leaves signed expiry in effect. Reject entries dated in the future.

Separate entries by URI, fetch mode and verification keys. Pass the same entity_jwks to Cache.key_for_jwks and Cache.delete_jwks as for the original lookup. Normalize nested objects in key arrays without sharing the input containers.

The default v2 namespace starts cold. Choose a fresh custom cache_key during a rolling upgrade. Retire old entries after old processes stop.

## Source

- [Regression comparisons and pressure run](../issues/20261219120421_provider-key-lifecycle.md)
- [Provider cache examples](../../spec/omniauth_openid_federation/jwks/provider_cache_spec.rb)
- [Refresh ordering and invalidation](20261219223726_provider-refresh-order.md)
- [Relying party key storage and migration](20261219124447_key-pair-recovery.md)
