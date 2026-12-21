# Interrupted relying party key updates

## Decisions

Implement the [RFC-0008 draft](../../rfcs/0008-key-pair-commit.md) in the working tree. A successful load returns the two roles from one committed record. A writer whose reply was lost needs to reload before retrying.

## Effects

FileStore coordinates cooperating local processes with a lock on the signing directory. The encryption rename commits a two-file update. The next load or write recovers an interrupted rotation. Keep the recovery files private and available to that process. Recovery may require write access even on load.

When both roles share a path, rotate generates one key and store rejects distinct keys. Use separate paths for distinct keys. Writes reject hard-linked targets.

CacheStore requires atomic replacement of one array at the configured prefix with the :pair suffix. It copies string values so a transform can reuse a buffer or decode in place. A false write result raises ConfigurationError. A nil result requires a matching readback.

Follow the [migration steps](../../README.md#rotating-relying-party-keys) before switching readers. The new reader ignores split entries even after eviction. Restore a missing pair from the authoritative key store.

## Source

- [Failure cases and pressure results](../issues/20261219123548_key-pair-commit.md)
- [Commit tests](../../spec/omniauth_openid_federation/key_pair_commit_spec.rb)
