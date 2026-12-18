# Authentication and federation endpoint audit

## Decisions

Review the callback from the provider through the strategy to the host app, then publication from the configured keys through the issuer cache to Rack and Rails. Use signed local fixtures, WebMock, a controlled clock and an in-memory cache. Correctness takes priority over cost. No live provider, release, dependency changes or persistent ceiling changes.

## Effects

Findings are observed with high confidence. Each security finding is confirmed for the named precondition. The regression specs own the evidence.

1. High severity and impact, low likelihood. Disclosure / public JWKS / FederationEndpoint / key material. A host supplying a private export let an anonymous reader get 200 from all three publication paths with that input. The builder, plain response and signed payload passed the fields through. Reject private RSA, EC and symmetric fields in published key lists before caching or signing. The test uses a placeholder. No production exposure was established.
2. Medium severity and impact, low likelihood. Type coercion / provider callback / IdTokenDecoding and UserinfoDecoding / identity. A provider with valid signing authority could supply a number for the subject or audience. A UserInfo response with numeric subject 42 attached its name to string subject "42". The callback reached the app even with malformed timestamps. Nine negative cases failed before the checks. The matching string case passed. Require the correct types before building the host identity. This does not demonstrate a signature bypass.
3. Medium severity and impact, medium likelihood. Stale data / issuer cache / FederationEndpoint / public keys. A public request after a rotation or expiry could retrieve the old set. A wrong document under the same cache key also required a prior cache write. Verify type, signature, key ID, issuer, subject, payload and lifetime on signed hits. Refresh stale values. The test advances time, changes the signer and changes the published keys independently. Previously the cache tests counted lookups and missed the returned content.
4. Medium severity, HTTP contract. Rack::Lint rejected uppercase header names. Rails and Rack advertised an hour for ten-second statements. Lowercase the raw Rack keys and bound response freshness on both surfaces. A host callback supplying its own subordinate JWT remains responsible for its validity.
5. Low severity, verification. The default RBS search path contained only core types. Loading sig exposed syntax errors, an invalid Rack tuple and missing declarations. Load the signatures explicitly in both commands. Validation checks declaration consistency. The external type names under spec/support/rbs do not verify third-party implementations.

The provider controls claims but the host owns identity binding. The session carries state and nonce. The host receives credentials and profile data on success. Failure instrumentation can include IP address, user agent, request path and error details. State and nonce values in the reviewed notifications were presence markers. Host log retention and downstream listeners were not measured. No new telemetry. CI action pins and package contents were inspected, without exercising publication credentials. The review does not cover every trust-chain path, host configuration, deployment or abuse limit. No UI, browser script, native interface, model, physical device, database or worker participates in these library paths.

### Pressure run

Started 2026-12-18 05:26 UTC on 3c7743d plus working changes, Ruby 4.0.10 arm64-darwin24. Calibration ran before the load ladder. The project fixture resolves a callable PEM key and signs an entity statement. The supplemental fixture uses the same two-key configuration with three Rack calls per repetition. Ten warmups, alternating route order by sample, GC before each sample. Cache hits are local with no external IO. Network is not_in_scope. Storage is cache value byte growth after warmup. CPU time is an energy proxy. Peak RSS is process_lifetime including fixture generation, shared by samples from the same invocation. The project meter returned zero RSS, so use the separate process reading. No stage memory or energy claim.

- SCENARIO=calibrate bundle exec ruby benchmarks/cooker.rb passed. Wall times in microseconds were 3, 2768, 7525 and 15229.
- bundle exec ruby tmp/audit18/probe.rb calibrate passed the distinct p95 fixture at 19, 38 and 57. The 20-operation check measured stage p95 of 556, 29 and 500 microseconds versus 19.23 ms total wall and 19.14 ms CPU.
- SCENARIO=baseline LOAD=L0 SAMPLES=3 bundle exec ruby benchmarks/cooker.rb
- SCENARIO=stress LOAD=L1 SAMPLES=5 bundle exec ruby benchmarks/cooker.rb
- SCENARIO=gate LOAD=L1 SAMPLES=5 bundle exec ruby benchmarks/cooker.rb passed benchmarks/ceilings.json. The separate PEM workload took 335.353 ms before and 382.421 ms after at 200 repetitions. The higher observed time warrants a controlled comparison before drawing a conclusion. Allocations went from 12233 to 9233.
- python3 tmp/audit18/run.py LABEL OPS SAMPLES ran the supplemental probe once per label below. The wrapper calls bundle exec ruby tmp/audit18/probe.rb OPS SAMPLES and appends the process peak from resource.getrusage(resource.RUSAGE_CHILDREN). The one-off scripts are local to the checkout.
- gem build omniauth_openid_federation.gemspec --output tmp/audit18/base.gem and the same command with final.gem measured packaged bytes.

The supplemental ceilings use the stress median times 1.15 for wall, CPU, allocations, stage p95 and storage. RSS uses the process peak times 1.15. Tighten signed p95 to 300000 ns and allocations to 28000. No write to the separate PEM budget. Stages are entity statement, plain JWKS and signed JWKS in that order. The initial final, low, repeat and confirm rows were a failed allocation recheck after cache guards changed. Resume at 16. In 11b repeat the same build after wall time diverged from CPU. In 5 restore validation after three configuration specs failed. In 6 restore strip after a UTF-16LE check failed. In 7 restore the snapshot after reversing the input array changed the first key after kid selection. In 15 limit the fast path to ASCII.

The gate uses the median per label. Limits are wall_ms 213.5435, cpu_ms 212.911, objects 28000, storage_B 0.0, entity_ns 740600.0, plain_ns 16100.0, signed_ns 300000, peak_B 66454323.2.

- stress Over signed_ns.
- 1 signed p95 ns, max 300000. Sign only on miss, compare cached claims to current config and verify on hit. Over objects, plain_ns.
- 2 plain p95 ns, max 16100. Return serialized JSON without double conversion. Over objects.
- 3 allocations, max 28000. Direct dispatch, create request for fetch only. Over objects.
- 4 allocations. Freeze Rack string literals. Over objects.
- 5 allocations. Avoid redundant entity validation. Over objects.
- 6 allocations. Avoid string strip copy on blank check. Over objects.
- 7 allocations. Avoid key copies in builder. Over objects.
- 8 allocations. Freeze builder literals. Over objects.
- 9 allocations. Remove unused JWT header members if JWT supplies them. Over objects.
- 10 allocations. Reduce per-hit cache overhead. Over objects.
- 11 allocations. Check type then signature, enforce expiration once in remaining duration. Over wall_ms, objects, entity_ns.
- 11b Over objects.
- 12 allocations. Guard public JWKs in one pass without key copies. Over objects.
- 13 allocations. Check keys by member lookup without a per-key enumerator. Over objects.
- 14 allocations. Reuse fixed default cache header, cap short lifetimes. Over objects.
- 15 allocations. ASCII-only strip predicate, retain original encoding handling. Pass.
- final Over objects.
- repeat Over objects.
- confirm Over objects.
- 16 allocations. Freeze validator literals at profiled key lookup. Over plain_ns.
- 17 plain p95 ns. Check only fields present in the key using a frozen lookup. Pass.
- prove Pass.
- prove2 Pass.
- prove3 Pass.

Raw samples follow in label, repetitions, wall_ms, cpu_ms, objects, storage_B, entity_ns, plain_ns, signed_ns, peak_B order. Each label is one process.

```text
check 20 19.23 19.14 2811 0 556000 29000 500000 54509568
base 50 46.43 46.34 7011 0 642000 26000 510000 55246848
base 50 46.68 46.57 7000 0 500000 16000 623000 55246848
base 50 46.54 46.43 7000 0 652000 29000 508000 55246848
stress 200 188.61 187.49 28011 0 654000 16000 507000 57786368
stress 200 186.15 185.77 28000 0 491000 14000 639000 57786368
stress 200 185.69 185.0 28000 0 645000 19000 506000 57786368
stress 200 185.59 184.99 28000 0 494000 14000 640000 57786368
stress 200 185.41 185.14 28000 0 644000 14000 485000 57786368
1 200 104.66 104.4 40611 0 514000 23000 81000 60669952
1 200 103.7 103.48 40600 0 515000 8000 67000 60669952
1 200 103.96 103.65 40600 0 515000 18000 68000 60669952
2 200 102.14 101.94 38211 0 530000 11000 64000 60112896
2 200 101.55 101.37 38200 0 508000 7000 63000 60112896
2 200 102.15 101.9 38200 0 512000 12000 64000 60112896
3 200 99.24 99.09 38211 0 497000 11000 60000 60063744
3 200 100.35 100.04 38200 0 532000 7000 63000 60063744
3 200 100.62 100.33 38200 0 508000 12000 59000 60063744
4 200 99.07 98.88 37411 0 509000 13000 61000 60719104
4 200 99.88 99.64 37400 0 524000 6000 78000 60719104
4 200 98.71 98.57 37400 0 511000 7000 46000 60719104
5 200 102.43 101.82 37211 0 553000 12000 79000 60260352
5 200 100.84 100.63 37200 0 508000 6000 77000 60260352
5 200 99.81 99.64 37200 0 510000 11000 59000 60260352
6 200 100.35 100.08 36211 0 503000 11000 56000 59736064
6 200 104.03 103.21 36200 0 617000 6000 66000 59736064
6 200 103.31 102.64 36200 0 549000 18000 68000 59736064
7 200 100.9 100.75 36811 0 500000 13000 61000 59506688
7 200 99.98 99.83 36800 0 489000 5000 67000 59506688
7 200 100.65 100.48 36800 0 491000 13000 58000 59506688
8 200 101.14 100.9 35811 0 496000 12000 55000 60325888
8 200 101.53 101.24 35800 0 510000 5000 65000 60325888
8 200 101.02 100.71 35800 0 538000 11000 58000 60325888
9 200 100.4 100.27 35611 0 482000 11000 58000 59899904
9 200 99.98 99.69 35600 0 502000 4000 50000 59899904
9 200 101.63 101.46 35600 0 506000 9000 63000 59899904
10 200 98.84 98.68 33011 0 496000 11000 54000 59015168
10 200 99.54 99.32 33000 0 492000 4000 49000 59015168
10 200 100.47 100.26 33000 0 510000 7000 42000 59015168
11 200 258.54 110.58 31411 0 4023000 41000 148000 59031552
11 200 308.31 110.9 31400 0 5858000 14000 335000 59031552
11 200 123.5 102.52 31400 0 675000 11000 50000 59031552
11b 200 115.66 103.99 31411 0 666000 21000 68000 59817984
11b 200 99.58 99.33 31400 0 488000 5000 61000 59817984
11b 200 100.01 99.76 31400 0 495000 11000 46000 59817984
12 200 101.38 101.16 36211 0 514000 15000 51000 59670528
12 200 100.31 100.11 36200 0 513000 7000 58000 59670528
12 200 100.28 100.14 36200 0 505000 12000 50000 59670528
13 200 103.19 102.97 32011 0 517000 21000 58000 59211776
13 200 102.16 102.0 32000 0 534000 8000 62000 59211776
13 200 101.33 101.16 32000 0 505000 15000 52000 59211776
14 200 100.41 100.28 29011 0 499000 14000 50000 58736640
14 200 100.57 100.4 29000 0 508000 8000 57000 58736640
14 200 101.07 100.86 29000 0 505000 15000 50000 58736640
15 200 102.59 102.01 27811 0 569000 18000 57000 58671104
15 200 100.25 100.04 27800 0 499000 7000 54000 58671104
15 200 100.13 99.9 27800 0 513000 12000 45000 58671104
final 200 101.33 101.22 29011 0 509000 14000 50000 59785216
final 200 101.7 101.48 29000 0 522000 8000 66000 59785216
final 200 102.36 102.14 29000 0 527000 18000 57000 59785216
final 200 102.03 101.67 29000 0 545000 8000 66000 59785216
final 200 101.35 101.11 29000 0 508000 18000 52000 59785216
low 50 25.14 25.12 7261 0 495000 16000 53000 54984704
low 50 25.11 25.09 7250 0 513000 8000 73000 54984704
low 50 25.53 25.48 7250 0 495000 23000 67000 54984704
repeat 200 101.63 101.43 29011 0 518000 18000 54000 59195392
repeat 200 102.32 102.04 29000 0 511000 8000 68000 59195392
repeat 200 102.48 102.16 29000 0 513000 16000 56000 59195392
confirm 200 108.22 103.41 29011 0 563000 16000 60000 59260928
confirm 200 102.83 102.54 29000 0 504000 8000 70000 59260928
confirm 200 103.85 102.82 29000 0 617000 16000 54000 59260928
16 200 103.71 103.32 27211 0 531000 20000 64000 59195392
16 200 102.9 102.56 27200 0 510000 8000 83000 59195392
16 200 102.16 101.92 27200 0 511000 18000 56000 59195392
17 200 101.41 101.26 27211 0 506000 11000 47000 59801600
17 200 102.86 102.55 27200 0 527000 9000 80000 59801600
17 200 101.43 101.14 27200 0 522000 15000 58000 59801600
prove 200 101.46 101.2 27211 0 521000 15000 54000 59326464
prove 200 100.76 100.54 27200 0 508000 7000 69000 59326464
prove 200 103.3 102.95 27200 0 545000 16000 53000 59326464
prove 200 99.49 99.27 27200 0 505000 6000 54000 59326464
prove 200 100.16 99.95 27200 0 504000 13000 48000 59326464
prove0 50 24.55 24.54 6811 0 494000 15000 49000 54607872
prove0 50 25.17 25.12 6800 0 555000 8000 60000 54607872
prove0 50 24.92 24.9 6800 0 501000 10000 42000 54607872
prove2 200 100.16 99.94 27211 0 511000 12000 48000 58949632
prove2 200 100.38 100.21 27200 0 490000 7000 55000 58949632
prove2 200 100.04 99.81 27200 0 523000 13000 50000 58949632
prove3 200 101.6 101.37 27211 0 505000 16000 60000 58540032
prove3 200 101.45 101.22 27200 0 509000 7000 69000 58540032
prove3 200 102.34 102.05 27200 0 530000 24000 62000 58540032
```

Original PEM workload samples in seconds, bytes and counts follow.

```text
L0 wall_s 0.09039499999926193 0.08937300000070536 0.08898799999951734
L0 cpu_s 0.09332700000000005 0.09143699999999996 0.09143100000000001
L0 rss_delta_bytes 0 0 0
L0 heap_delta_bytes 682204 608310 608310
L0 storage_delta_bytes 0 0 0
L0 network_in_bytes 0 0 0
L0 network_out_bytes 0 0 0
L0 allocated_objects 4027 3083 3083
L1 wall_s 0.3353139999999257 0.3599999999987631 0.33416700000088895 0.3353530000003957 0.3383319999993546
L1 cpu_s 0.33729700000000007 0.350526 0.33572799999999997 0.3365659999999998 0.33869999999999967
L1 rss_delta_bytes 0 0 0 0 0
L1 heap_delta_bytes 2494654 2420760 2420760 2420760 2420760
L1 storage_delta_bytes 0 0 0 0 0
L1 network_in_bytes 0 0 0 0 0
L1 network_out_bytes 0 0 0 0 0
L1 allocated_objects 13177 12233 12233 12233 12233
```

### Paired check and stop

The initial PEM time increase did not repeat with the same signing key. Exported the base with git archive HEAD lib benchmarks into tmp/audit18/original, then ran bundle exec ruby tmp/audit18/paired.rb. Each of three pairs alternated order with three samples per process. One in-memory fixture key fed both PEM resolution and signing. The check verified the signature, key ID and loaded Rack source before measurement. Bundler also loaded the same version constant from the gemspec. Median wall was 381.891 ms before and 380.797 ms after. The ranges overlap. Do not infer a speedup for this workload.

```text
tmp/audit18/original/benchmarks/cooker.rb {"wall_s":[0.3801050000001851,0.3818910000009055,0.37892400000055204],"cpu_s":[0.38209,0.3831220000000001,0.38002399999999986],"allocated_objects":[13047,12233,12233]}
benchmarks/cooker.rb {"wall_s":[0.38228800000069896,0.3791849999979604,0.38053600000057486],"cpu_s":[0.384378,0.38025699999999996,0.3817360000000001],"allocated_objects":[9252,9233,9233]}
benchmarks/cooker.rb {"wall_s":[0.3791060000003199,0.37996100000236765,0.38151700000162236],"cpu_s":[0.38101599999999997,0.38117099999999987,0.38270899999999997],"allocated_objects":[9252,9233,9233]}
tmp/audit18/original/benchmarks/cooker.rb {"wall_s":[0.3833699999995588,0.38349499999822,0.38288200000170036],"cpu_s":[0.38512700000000005,0.3843890000000001,0.383986],"allocated_objects":[13047,12233,12233]}
tmp/audit18/original/benchmarks/cooker.rb {"wall_s":[0.384105000001,0.38034499999776017,0.3813010000012582],"cpu_s":[0.386004,0.38136600000000015,0.38241400000000014],"allocated_objects":[13047,12233,12233]}
benchmarks/cooker.rb {"wall_s":[0.3807970000016212,0.38224600000103237,0.3839250000019092],"cpu_s":[0.382871,0.3835339999999999,0.385209],"allocated_objects":[9252,9233,9233]}
```

Stopped at 05:48 UTC after 17 trials and three passing supplemental runs. The 200-repetition mixed workload fell from 185.69 to 100.76 ms median wall and from 28000 to 27200 allocations. Median signed p95 went from 507 to 54 microseconds. The package grew from 115200 to 116224 bytes. No claim about lower resident memory. Stop here because plain p95 varies by route order, further reductions risk changing key snapshots and the gates pass. No general production latency claim.

### Verification

- POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec spec/omniauth_openid_federation/strategy/identity_binding_spec.rb passed 10 examples after 9 failures.
- POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec spec/omniauth_openid_federation/served_jwks_spec.rb spec/omniauth_openid_federation/strategy/identity_binding_spec.rb passed 20 examples.
- bundle exec rspec passed 1318 examples.
- BUNDLE_PATH="$PWD/vendor/bundle" BUNDLE_GEMFILE=gemfiles/rails8_ruby4.gemfile bundle exec rspec passed 1340 examples.
- RUBOCOP_CACHE_ROOT=tmp/audit18 make lint passed 195 files and local RBS validation after removing a redundant require.
- git diff --check passed.

## Next

Review the release draft. Confirm cache retention and key rotation with the host's actual adapter before applying local latency observations to production. Hosts that previously published a private export should assess exposure and replace affected keys.

## Source

- [Engineering change record](../changelogs/20261218054521_identity-and-key-publication.md)
- [OpenID Connect Core, ID token](https://openid.net/specs/openid-connect-core-1_0.html#IDToken) supports the string subject, audience and numeric time checks. A single audience may be a string.
- [OpenID Connect Core, UserInfo](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse) supports exact subject matching.
- [Project probe](../../benchmarks/cooker.rb)
- [Callback cases](../../spec/omniauth_openid_federation/strategy/identity_binding_spec.rb)
- [Publication cases](../../spec/omniauth_openid_federation/served_jwks_spec.rb)
