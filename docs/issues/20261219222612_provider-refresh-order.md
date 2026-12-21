# Ordering overlapping provider key refreshes

## Decisions

Check which provider keys a subsequent caller can reuse when requests overlap. A fetch starts its refresh before HTTP. For one cache slot the most recent refresh start determines eligibility. No provider version ordering is inferred from local timestamps. A caller may still use the validated network response to its own request.

## Effects

Initial candidates from the read-only pass, in order of impact.

1. High impact on key selection. ProviderCache writes after HTTP without checking whether a newer owner started. Replay completions in every order under the same clock reading.
2. High impact on explicit invalidation. A pending fetch can repopulate a deleted slot. Include key-related retries and failed refreshes.
3. Medium operational impact. A separate read and write can race at the adapter boundary. Require read-side validation even if a writer has just checked the slot. Bound storage under repeated rotations. Measure the warm path separately from a forced refresh.

### Model and observed failures

For a fixed slot, let G be the most recently stored registration, or absent after deletion. An entry E is eligible only when G exists, E.generation equals G, E.scope equals the requested scope and the read time lies in [stored, deadline). Apply every configured lifetime. With conditional replacement, the committed entry carries G. A key-related retry retains its first registration. An unsuccessful registration cannot establish an ordering.

Fix three cold registrations A, B, C at one clock reading. For each of the 3! completion orders, each caller should receive its own response and the next read should return C without HTTP. The previous implementation failed four orders. A late response could also restore a deleted set or win after a failed forced refresh. Tests use controlled WebMock completions without sleeps. A fork test with separate Rails FileStore connections checks visibility between processes.

The opening selection failed 12 of 15 examples. After the first fix, three more failures isolated adapter switching, rejected writes and the cost of a race during publication. Later experiments exposed clock movement, delayed acknowledgements and differences between bulk read interfaces. Replaying all 24 examples against the opening library failed 19. All 24 pass on the final library. Counts describe examples, including multiple schedules of one defect.

### Storage and IO

A plain hit changed from one read to two. The Rails adapter groups the two keys into one read_multi call where supported. The MemoryStore test recorded two read notifications before grouping and one after. This is a store API count. Remote round trips depend on the backend. A forced refresh changed from delete and write to delete, register, check ownership and write. The optional conditional adapter uses delete, register and atomic replacement. Its test uses a deterministic in-memory implementation.

There is one stable result slot and one marker per identity, or a single slot with conditional replacement. Eight rotations kept the test adapter at three entries or fewer including the separate rate limiter. Without a local TTL, markers can remain after a failed or expired response. The bound is per slot. With plain writes an overlap inside a store operation can displace the winning result. A mismatch causes a miss and an extra request. The guarantee assumes coherent storage, successful invalidation and atomic individual writes. Concurrent requests are not coalesced.

### Replay and checks

The comparison uses cbf2a6c plus earlier working changes. Before editing, saved the library with `mkdir -p tmp/ordering/original; cp -R lib tmp/ordering/original/`. The opening snapshot is local. A bare checkout of that revision lacks the earlier work. The maintained regressions run directly from this tree.

```sh
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/federation/signed_jwks_spec.rb spec/omniauth_openid_federation/strategy/resolve_jwks_for_validation_spec.rb
bundle exec appraisal rails8 -- bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml
RUBOCOP_CACHE_ROOT=tmp/ordering make lint
git diff --check
```

The intermediate broader selection passed 220 examples. The final parallel run passed all 99 files. An old serial coverage fragment was moved aside and restored after merging the five current fragments. Line coverage was 4514/4840 (93.26%) across 73 files, including 89/91 in provider_cache.rb. Lint passed on 206 files and RBS validation passed. The whitespace check passed.

Opening replay from the saved copy, with the same final specs and support files:

```sh
set -e
git archive cbf2a6c app config .rspec | tar -xf - -C tmp/ordering/original
mkdir -p tmp/ordering/original/spec/omniauth_openid_federation/jwks
cp -R spec/support spec/spec_helper.rb spec/rails_helper.rb tmp/ordering/original/spec/
cp spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb tmp/ordering/original/spec/omniauth_openid_federation/jwks/
export BUNDLE_GEMFILE="$PWD/gemfiles/rails8.gemfile"
cd tmp/ordering/original
POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec -Ilib spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb
```

### Pressure measurements

2026-12-19, 22:30:39 to 22:36:25 EET, arm64 macOS, Ruby 4.0.10. One operation forces a refresh and then reads the same slot. Alternate two four-key fixtures, reject a miss or wrong result and cap the direct in-memory adapter at two entries. Network, provider latency, signature verification, rate limiting and real store IO are outside this measurement. Process CPU is a work proxy. Energy was not measured.

```sh
ruby benchmarks/provider_refresh.rb
SCENARIO=baseline ruby benchmarks/provider_refresh.rb
SCENARIO=stress ruby benchmarks/provider_refresh.rb
SCENARIO=propose ruby benchmarks/provider_refresh.rb
SCENARIO=gate ruby benchmarks/provider_refresh.rb
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks/refresh_order_spec.rb
```

Calibration separated synthetic p95 values 19 and 57 ns. The initial 100-operation sample recorded 6000 and 4000 ns, 0.898 ms wall and 0.900 ms CPU. The gate takes the median of five samples per metric. The 1.15 multiplier proposed 5750 and 4600 ns, 21.3624 and 21.19565 ms and 108100 allocations rounded. Started at 5600 and 4500 ns, 21 ms each and 104000 objects. Before cycle 4 tightened both totals to 20 ms and objects to 87000. Kept those limits through subsequent failures.

The opening library measured 12.696 ms wall and 74000 objects for 2000 operations. Initial ordering checks measured 18.196 ms and 94000 objects. Final measurements were 15.517 ms and 78000 objects. Refresh p95 rose from 3000 to 4000 ns relative to opening. Hit p95 stayed at 3000 ns. Alternating opening, final, final, opening confirmed additional local work. No end-to-end speedup is implied.

### Iterations

Each cycle ran the gate and the focused spec before the final split. The focused set passed 18 examples in cycles 1-5, 20 in cycle 6, 21 in cycles 7-9 and 22 in cycle 10. Added regressions after testing the candidates.

1. CPU. Reused the opaque scope instead of computing a second digest. Passed and retained.
2. Allocations. Skipped deadline arrays for unbounded entries. Passed and retained.
3. CPU. Anonymous block forwarding missed both stage limits. Dropped.
4. Allocations. Froze the derived key. Passed without reducing allocations. Dropped.
5. Hit latency. Moving expiry before the second read passed timing but failed a new test advancing the clock during that read. Restored the final check. Another failing example required rejecting a signed result expiring during publication.
6. Refresh latency. Skipping deletion based on write acknowledgement passed timing but lost the winner when an older nil acknowledgement arrived late. Restored deletion before registration.
7. CPU. An array record passed without a CPU gain. Kept named fields.
8. CPU. Captured the adapter once. Passed and retained for consistent selection throughout a request.
9. CPU. A base64 marker passed with higher CPU. Dropped.
10. Rails read calls. Grouped reads and isolated the Rails API after a custom adapter test failed. Retained the measured store call reduction. The local gate first missed both stages and wall time, then also CPU. Final checkA, checkB and verified passed unchanged limits. Stopped at ten cycles. Further changes need evidence from the host store.

Each heading line below gives run, operations per sample and process lifetime peak RSS in bytes from a fresh child using resource.getrusage(RUSAGE_CHILDREN). RSS includes setup and is observational. Each sample gives refresh p95 ns, hit p95 ns, wall ms, CPU ms and allocated objects. Slashes separate samples. Runs prefixed prior used the same probe and memory adapter against the opening copy.

```text
baseline 500 23052288
6000 4000 4.748 4.732 23500 / 4000 3000 4.358 4.359 23500 / 8000 8000 5.218 5.220 23500 / 5000 4000 4.761 4.758 23500 / 5000 4000 4.501 4.497 23500
stress 2000 23773184
5000 4000 18.550 18.509 94000 / 5000 4000 18.112 18.068 94000 / 5000 3000 18.023 17.957 94000 / 5000 4000 18.196 18.139 94000 / 5000 4000 18.311 18.231 94000
propose 2000 23379968
5000 4000 18.669 18.645 94000 / 5000 4000 18.150 18.081 94000 / 5000 4000 18.576 18.431 94000 / 5000 4000 19.530 19.316 94000 / 5000 4000 18.216 18.150 94000
prior 2000 23363584
3000 3000 14.530 14.353 74000 / 3000 3000 12.932 12.821 74000 / 3000 3000 12.205 12.118 74000 / 3000 4000 12.696 12.677 74000 / 3000 3000 11.850 11.831 74000
1 2000 25640960
6000 6000 17.478 17.464 82000 / 4000 3000 15.179 15.158 82000 / 7000 6000 16.624 16.611 82000 / 5000 4000 16.242 16.213 82000 / 4000 3000 15.570 15.547 82000
2 2000 25608192
7000 6000 17.745 17.715 78000 / 5000 5000 16.436 16.390 78000 / 5000 3000 15.691 15.668 78000 / 6000 4000 16.388 16.330 78000 / 5000 3000 16.326 16.262 78000
3 2000 25378816
7000 7000 17.792 17.776 78000 / 8000 7000 17.637 17.597 78000 / 5000 6000 16.382 16.367 78000 / 7000 5000 17.022 17.006 78000 / 4000 3000 15.427 15.411 78000
4 2000 25673728
5000 3000 17.591 17.548 78000 / 5000 3000 15.893 15.868 78000 / 5000 3000 16.559 16.421 78000 / 5000 3000 15.775 15.680 78000 / 5000 4000 16.852 16.708 78000
5 2000 25509888
5000 4000 18.225 18.195 78000 / 5000 3000 16.432 16.417 78000 / 4000 3000 15.885 15.869 78000 / 8000 6000 17.917 17.874 78000 / 7000 6000 17.019 17.011 78000
6 2000 25755648
5000 4000 18.205 18.026 78000 / 5000 3000 16.451 16.371 78000 / 6000 5000 16.420 16.409 78000 / 4000 3000 15.085 15.056 78000 / 4000 3000 15.513 15.491 78000
7 2000 25493504
5000 3000 18.087 18.034 78000 / 4000 3000 16.451 16.433 78000 / 4000 3000 16.333 16.301 78000 / 5000 3000 17.111 16.906 78000 / 4000 3000 17.132 16.936 78000
8 2000 25690112
5000 3000 17.046 17.002 78000 / 5000 3000 16.380 16.352 78000 / 4000 3000 15.679 15.672 78000 / 5000 3000 16.400 16.358 78000 / 4000 3000 15.767 15.752 78000
9 2000 25657344
5000 3000 18.711 18.671 78000 / 5000 3000 17.593 17.523 78000 / 5000 3000 17.050 17.031 78000 / 5000 3000 17.360 17.276 78000 / 5000 3000 17.559 17.389 78000
10 2000 25673728
14000 9000 27.844 22.270 78000 / 9000 6000 22.364 19.388 78000 / 7000 5000 22.478 18.994 78000 / 9000 5000 22.234 19.096 78000 / 14000 5000 23.407 20.052 78000
repeat10 2000 25608192
25000 12000 32.084 24.600 78000 / 10000 5000 26.247 20.124 78000 / 33000 20000 40.378 22.700 78000 / 53000 45000 71.639 26.686 78000 / 47000 30000 138.141 26.713 78000
priorA 2000 23281664
3000 3000 13.113 13.104 74000 / 3000 3000 13.191 13.146 74000 / 3000 3000 12.782 12.713 74000 / 3000 3000 12.185 12.170 74000 / 3000 3000 11.920 11.902 74000
checkA 2000 25362432
5000 3000 17.188 17.154 78000 / 4000 3000 15.688 15.673 78000 / 4000 3000 15.490 15.483 78000 / 4000 3000 15.661 15.631 78000 / 4000 3000 14.975 14.966 78000
checkB 2000 25493504
5000 3000 17.015 16.995 78000 / 4000 3000 15.563 15.555 78000 / 4000 3000 15.836 15.797 78000 / 4000 3000 15.482 15.465 78000 / 4000 3000 15.691 15.661 78000
priorB 2000 23019520
3000 3000 12.193 12.180 74000 / 3000 3000 12.235 12.217 74000 / 3000 3000 12.261 12.247 74000 / 3000 3000 12.120 12.087 74000 / 3000 3000 12.326 12.283 74000
verified 2000 25509888
4000 3000 17.128 17.111 78000 / 4000 3000 15.222 15.216 78000 / 4000 3000 15.517 15.509 78000 / 4000 3000 15.782 15.745 78000 / 4000 3000 15.036 15.029 78000
```

### Additional checks

```sh
gem build omniauth_openid_federation.gemspec --output tmp/ordering/base.gem
gem build omniauth_openid_federation.gemspec --output tmp/ordering/final.gem
wc -c tmp/ordering/*.gem
SCENARIO=gate ruby benchmarks/provider_keys.rb
SCENARIO=gate ruby benchmarks/metadata_policy.rb
SCENARIO=gate ruby benchmarks/key_pair.rb
```

The two local builds, before and after the change, measured 118784 and 119808 bytes. Provider keys and metadata policy passed. The separate key pair gate missed store p95 and wall twice (9.710 ms and 959.615 ms, then 12.640 ms and 1364.150 ms). Repeated the same gate with the opening and final libraries in that order, then reversed. Store p95 was 1.811, 1.133, 1.183 and 1.062 ms. The first opening run missed both stage limits. Both final runs and the second opening run passed. Pair store source was identical across the comparison. The cause of the timing variation remains unresolved.

## Next

- Verify host cache consistency across workers and any conditional replacement with the actual deployment backend before relying on it. See the [local FileStore schedules](20261219224825_concurrent-provider-cache-writes.md) for the bounded comparison.
- Repeat the key pair measurements on an idle target filesystem before changing any budget. Keep the existing limits.

## Source

- [Earlier cache expiry checks](20261219120421_provider-key-lifecycle.md)
- [Pair publication follow-up](20261219123548_key-pair-commit.md)
- [Refresh contract](../../rfcs/0007-provider-key-refresh.md)
- [Registration and expiry schedules](../../spec/omniauth_openid_federation/jwks/refresh_order_spec.rb)
- [Adapter and process tests](../../spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb)
- [Pressure probe](../../benchmarks/provider_refresh.rb) and [limits](../../benchmarks/provider_refresh_limits.json)
- [Change record](../changelogs/20261219223726_provider-refresh-order.md)
