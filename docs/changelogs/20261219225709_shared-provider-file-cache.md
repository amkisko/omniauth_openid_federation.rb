# Shared provider file cache

## Decisions

Keep the [RFC-0007](../../rfcs/0007-provider-key-refresh.md#overlapping-refreshes) two-slot format. Serialize local file operations that can displace an eligible response or remove a directory during a write. Allow parallel readers and keep HTTP outside the lock.

## Effects

When the Rails adapter wraps a local FileStore directly, registration, publication and deletion each take an exclusive lock on the cache directory. A read may evict an expired file and therefore takes a shared lock. A forced refresh under lock replaces its registration directly and clears eligibility on failure. An interruption during lock acquisition closes the directory handle.

Workers sharing a directory take turns writing, even for different providers. HTTP requests run outside the lock. Concurrent misses can still start separate requests. Without directory locking, workers use the ordinary generation checks. A reader checks a mismatched pair once more before fetching again.

## Source

- [Failure schedules, timings and limits](../issues/20261219224825_concurrent-provider-cache-writes.md)
- [Concurrent writer regression cases](../../spec/omniauth_openid_federation/jwks/concurrent_writers_spec.rb)
- [Deployment requirements](../../README.md#refreshing-provider-keys)
