# Overlapping provider key refreshes

## Decisions

Implement registration order for the [RFC-0007 draft](../../rfcs/0007-provider-key-refresh.md#overlapping-refreshes). The current generation determines reuse. Retries keep the original registration. Each caller still receives its own validated network response.

## Effects

A late response cannot become eligible after a newer registration or explicit invalidation. If the newest registered request fails, the next reader must fetch again. A signed response that expires during the cache write is rejected. Readers check the deadline after cache IO.

A read/write adapter uses two slots. A racing result write can cost a new fetch. A custom adapter with atomic conditional replacement can use one slot and keep the winner without another fetch. The Rails adapter groups reads when its store supports read_multi. The type declarations now match the adapter's read and write methods.

## Source

- [Failure schedules, pressure runs and limits](../issues/20261219222612_provider-refresh-order.md)
- [Shared file cache coordination](20261219225709_shared-provider-file-cache.md)
- [Host adapter considerations](../../README.md#refreshing-provider-keys)
