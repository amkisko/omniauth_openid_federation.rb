# Provider key reuse and file rotation

## Participants

Andrei Makarov (@amkisko)

## Decisions

Follow a fetched key set through the next consumer, including retry and expiry. Compare each rotated key with a fresh file read. Use the actual public fetchers, local signed fixtures, a controlled clock, simulated HTTP and temporary directories. Limit pressure measurements to the repeated local preparation of provider keys.

## Effects

The initial trace ranked provider cache scope and lifetime, signed refresh failures and overwritten files as high impact. Bypassed retry publication ranked medium for availability. Local counterexamples confirmed each with high confidence. Counts refer to test cases. Several cases exercise the same underlying problem.

### Findings and boundaries

1. A response signed for a particular verifier set could be reused by the generic fetcher under other verifiers at the same URI. A custom slot had the same problem in the signed fetcher. A nested signed response lost its expiry on extraction. Both fetchers could reuse expired values. Scope each lookup, including custom slots. Store a snapshot and enforce the minimum deadline on read. A cache retaining object references exposed changes made by a previous reader.
2. The proactive refresh path swallowed signed fetch failures. Two apparent success cases supplied a missing key ID and allowed a plain response to pass. Correct the key ID, remove the extra response and assert no plain request after a failed advertised refresh. The existing public wrapper test expressly expected fallback on HTTP 500. [RFC-0007](../../rfcs/0007-provider-key-refresh.md) records the proposed change to that behavior. A trial implementation put standard refreshes under a different scope from the strategy. A second consumer caught the stale key. Use the plain scope when the statement has no signed source.
3. On a shared file, rotation returned a signing key different from the one read back. Two role writes to one path overwrote each other. Prepare one shared key or require distinct paths. Prepare both files before replacing either. Reject unusable destinations and hard links. With CacheStore, failure of the second transform could leave the first key changed. A rejected write still returned success. The [earlier CacheStore work](20261111204500_engine-mount-and-cachestore-followups.md) covered successful transforms. Prepare both values first and check failed or ambiguous writes.
4. An HTTP 401 followed by success and a second consumer took three GETs. The successful retry now populates the cache. The same sequence takes two GETs on all three paths. A second key-related failure propagates after two attempts. Transport retries are separate. A warm hit takes one cache read and no HTTP. The RP store still uses two writes on success. A nil response adds at most one read per write. A shared file rotation drops from two generated keys and two writes to one each.
5. The canonical field map could silently merge string and symbol aliases. Reject duplicate names. Normalize object fields inside arrays without aliasing the input containers. A strict first pass rejected the previously supported single-key JSON response. The full strategy suite caught it. Keep this plain response while rejecting a malformed keys array.

The check assumes trusted cache storage, application-controlled file paths and synthetic HTTP. No production exposure, multi-process ordering, distributed clock guarantees, key custody, release or UI assessment. The previous publication checks cover outbound responses. This pass covers subsequent inbound readers. The signed response format stays compatible with the existing fixtures. It does not establish full conformance with [section 5.2.1](https://openid.net/specs/openid-federation-1_0-final.html#section-5.2.1).

### Reproduction

The snapshot was taken before this pass at cbf2a6c plus the earlier [policy and resolver work](20261219115702_federation-contract-pressure.md). The first corrected selection failed 17 of 26 examples. The next selection exposed four more issues in 49 examples, then passed. Before the final CacheStore pass the expanded comparison failed 48 of 116 on the original and passed all 116 on the changes. Four new CacheStore cases failed in 12 examples before the last fix. The final comparison failed 52 of 120 on the snapshot and passed all 120 on the changes. The copied library emitted a duplicate version constant warning from Bundler. An earlier invocation duplicated the command prefix and ran zero examples. Only completed comparisons count.

Save the original lib before editing and copy the final specs into that sandbox. The command sequence below combines the snapshot setup and the final replay.

```sh
mkdir -p tmp/rotation/original
cp -R lib tmp/rotation/original/
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks/provider_cache_spec.rb spec/omniauth_openid_federation/jwks/rotate_spec.rb spec/omniauth_openid_federation/relying_party_key_store_spec.rb spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/jwks/normalizer_spec.rb spec/omniauth_openid_federation_spec.rb spec/omniauth_openid_federation/strategy/resolve_jwks_for_validation_spec.rb
(
set -e
git archive cbf2a6c app config .rspec | tar -xf - -C tmp/rotation/original
mkdir -p tmp/rotation/original/spec
cp -R spec/support spec/spec_helper.rb spec/rails_helper.rb spec/omniauth_openid_federation_spec.rb spec/omniauth_openid_federation tmp/rotation/original/spec/
export BUNDLE_GEMFILE="$PWD/gemfiles/rails8.gemfile"
cd tmp/rotation/original
POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec -Ilib spec/omniauth_openid_federation/jwks/provider_cache_spec.rb spec/omniauth_openid_federation/jwks/rotate_spec.rb spec/omniauth_openid_federation/relying_party_key_store_spec.rb spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/jwks/normalizer_spec.rb spec/omniauth_openid_federation_spec.rb spec/omniauth_openid_federation/strategy/resolve_jwks_for_validation_spec.rb
)
```

The first full run exposed the public fallback expectation and single-key regression. After the fixes and final storage tests the following commands passed.

- `bundle exec appraisal rails8 -- bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml` ran 96 files across five workers. Five fresh fragments covered 4430 of 4755 lines across 72 files (93.17%). The stale serial fragment was moved aside during the run and restored afterwards.
- `RUBOCOP_CACHE_ROOT=tmp/rotation make lint` passed 201 files and RBS validation. `git diff --check` passed.
- `gem build omniauth_openid_federation.gemspec --output tmp/rotation/base.gem` and `gem build omniauth_openid_federation.gemspec --output tmp/rotation/final.gem` produced local packages of 116736 and 117248 bytes by `wc -c tmp/rotation/*.gem`. No publish.
- `SCENARIO=gate ruby benchmarks/metadata_policy.rb` passed after sharing the calibration and measurement code. The policy and provider scenarios keep separate fixtures and ceilings.

### Pressure episode

Local macOS arm64, Ruby 4.0.10, 2026-12-19 from 12:09 to 12:14 EET. The [probe](../../benchmarks/provider_keys.rb) times canonical identity and normalization separately, checking all six field sets and the expected digest. Input count per batch rises from 500 to 2000. It excludes network, cache IO, signing, signature validation and response copying. No on-disk fixture or cache growth in the probe. Process CPU is a work proxy. Read RSS as a process peak per invocation. The gate covers p95 per stage, wall and CPU per batch, and allocated objects. It makes no stage memory or end-to-end speed claim.

`ruby benchmarks/provider_keys.rb` calibrated the stages at 19 and 57 ns. The direct 100-operation warmup reported 26000 and 10000 ns against 3.564 ms wall and 3.567 ms CPU for the batch. The stress and proposal wall medians were 59.988 and 60.039 ms. All gates compare medians of five samples. The proposal multiplies each median by 1.15. The initial limits in series order were 23000, 11000, 65, 65 and 490000. Before cycle 4 the limits dropped to 22000, 11000, 62, 62 and 360000. Before cycle 8 they dropped to the [retained limits](../../benchmarks/provider_keys_limits.json).

Each numbered run used `SCENARIO=gate ruby benchmarks/provider_keys.rb` via the local wrapper described below and `POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/jwks/normalizer_spec.rb` with 20 passing examples per cycle. The primary metric comes first. The numbered labels reference the samples below.

1. scope_ns. Load JSON once. Pass. Keep the simpler require.
2. allocated. Fill the ordered hash directly without key-value pair arrays. Pass and keep.
3. scope_ns. Convert names once and sort strings. Pass and keep.
4. allocated. Use frozen symbol names when canonicalizing. Allocation passed. All timing limits failed with 301.130 ms median wall versus 65.479 ms CPU. The cause is unknown. Restoring this exact variant after cycle 5 and measuring again passed unchanged limits. Keep.
5. scope_ns. Special case singleton objects. Pass. Drop the branch for a one tick difference and more allocations.
6. allocated. Iterate object fields with each_pair in the normalizer. Pass and keep.
7. allocated. Use frozen symbol names during normalization. Pass and keep.
8. normalize_ns. Use native key and value transforms. Pass. Drop because the primary did not improve.
9. normalize_ns. Check string leaves first. Pass. Drop after cycle 10 because the difference was one tick without a wall improvement.
10. allocated. Sort the temporary key array in place. Pass and keep.

The final run removed cycle 9. The checked run includes the subsequent extraction of the field ordering helper and earlier duplicate check. Both passed. Stop at 118000 allocations per batch versus 464000 for the correctness baseline and 452000 for the pre-audit implementation. The checked median wall was 51.936 ms versus 59.988 and 54.561 ms respectively. The normalization p95 rose from 7000 ns before the audit to 8000 ns with recursive array support. Peak process memory rose from 28573696 bytes on the original to 30441472 in the checked run. No remaining measured gain justified another special case.

For replay, run the [documented scenarios](../../spec/README.md#provider-key-reuse) on an idle machine. The original comparison used the same benchmark files copied into the saved tree. The local wrapper invoked `ruby benchmarks/provider_keys.rb` in a fresh child per label with SCENARIO set to baseline, stress, propose, measure for prior or gate otherwise. It read Python resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss after each child exited. Each header gives label, repetitions and peak bytes. Rows give scope p95 ns, normalize p95 ns, wall ms, CPU ms and allocations. Times rounded to 0.001 ms.

```text
baseline 500 28590080
20000 9000 14.814 14.791 116000
23000 9000 15.080 15.068 116000
24000 11000 15.963 15.947 116000
25000 10000 14.989 14.968 116000
22000 10000 14.652 14.641 116000
stress 2000 28278784
20000 9000 59.988 59.599 464000
21000 10000 61.803 61.545 464000
20000 10000 59.466 59.237 464000
22000 10000 60.662 60.533 464000
21000 10000 59.092 58.997 464000
propose 2000 28524544
21000 10000 60.239 60.167 464000
24000 10000 64.041 63.908 464000
21000 9000 59.020 58.896 464000
21000 9000 60.039 59.919 464000
21000 10000 59.568 59.493 464000
prior 2000 28573696
20000 7000 55.013 54.884 452000
19000 7000 55.246 55.162 452000
18000 7000 53.115 53.026 452000
19000 7000 54.558 54.444 452000
20000 8000 54.561 54.459 452000
1 2000 29081600
20000 9000 59.779 59.521 460000
24000 10000 62.950 62.817 460000
21000 10000 59.670 59.524 460000
19000 9000 57.516 57.350 460000
19000 9000 57.720 57.606 460000
2 2000 28409856
19000 9000 56.409 56.324 374000
19000 9000 56.258 56.153 374000
19000 9000 56.341 56.255 374000
19000 9000 56.152 56.063 374000
18000 9000 55.639 55.539 374000
3 2000 27017216
18000 9000 53.595 53.523 314000
18000 9000 53.963 53.833 314000
18000 10000 54.800 54.645 314000
18000 9000 54.068 54.002 314000
17000 9000 53.433 53.350 314000
4 2000 27361280
39000 20000 301.130 65.479 270000
185000 35000 730.546 81.664 270000
223000 32000 569.125 83.754 270000
42000 20000 298.533 65.422 270000
15000 9000 53.382 53.053 270000
5 2000 27394048
17000 9000 53.755 53.658 274000
16000 9000 53.195 53.131 274000
16000 9000 53.530 53.260 274000
17000 9000 54.303 54.176 274000
20000 10000 59.030 57.649 274000
repeat4 2000 27410432
16000 9000 53.304 53.201 270000
23000 19000 60.624 56.598 270000
16000 9000 53.209 53.066 270000
18000 10000 54.246 53.905 270000
41000 23000 114.566 66.162 270000
6 2000 29081600
19000 8000 50.799 50.718 174000
18000 8000 48.978 48.872 174000
18000 8000 49.614 49.507 174000
17000 8000 48.924 48.842 174000
19000 8000 49.498 49.351 174000
7 2000 29851648
19000 8000 49.107 48.892 132000
18000 8000 48.348 48.226 132000
18000 8000 49.129 48.999 132000
17000 8000 48.850 48.716 132000
18000 8000 49.043 48.832 132000
8 2000 29474816
18000 8000 51.743 51.137 132000
18000 8000 49.520 49.229 132000
17000 8000 50.348 50.143 132000
18000 8000 51.037 50.609 132000
19000 8000 50.114 50.028 132000
9 2000 29196288
17000 7000 48.673 48.561 132000
17000 7000 48.856 48.621 132000
18000 8000 53.253 51.420 132000
17000 7000 50.661 49.743 132000
17000 7000 49.780 49.329 132000
10 2000 30212096
17000 7000 49.026 48.768 118000
16000 7000 47.447 47.358 118000
16000 7000 48.000 47.856 118000
16000 7000 47.738 47.616 118000
16000 7000 48.574 48.190 118000
final 2000 30228480
17000 8000 49.106 48.973 118000
17000 8000 48.742 48.597 118000
17000 8000 48.880 48.757 118000
18000 8000 49.351 49.123 118000
17000 8000 48.454 48.319 118000
checked 2000 30441472
33000 15000 59.850 55.319 118000
17000 8000 50.730 50.190 118000
18000 8000 52.261 51.297 118000
18000 8000 51.936 51.137 118000
17000 8000 50.737 50.176 118000
```

## Next

Review the draft before releasing the signed refresh change. The [ordering pass](20261219222612_provider-refresh-order.md) supersedes the warm-read budget above and covers concurrent refreshes. The [pair publication pass](20261219123548_key-pair-commit.md) supersedes the two-write baseline above for relying party keys. Evaluate the signed response type and claim layout separately with interoperability fixtures.

## Source

- [Earlier contract checks](20261219115702_federation-contract-pressure.md)
- [Provider key regression cases](../../spec/omniauth_openid_federation/jwks/provider_cache_spec.rb)
- [Engineering changelog and deployment notes](../changelogs/20261219121347_provider-key-refresh.md)
