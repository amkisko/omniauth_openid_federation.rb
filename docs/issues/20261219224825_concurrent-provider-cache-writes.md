# Concurrent provider cache writes

## Decisions

Measure avoidable provider calls on a shared local Rails FileStore. Keep the two-slot format and the reader's generation, scope and deadline checks. Use synthetic responses. The provider remains authoritative. Losing both cache entries requires another fetch from the selected provider endpoint.

## Effects

Ranked candidates from the read-only pass.

1. High impact on availability. A delayed result write can displace the newer response after checking its registration. A miss consumes one of ten default requests in a minute. Reproduce between processes at the store write boundary.
2. Medium impact on load. A read spanning two completed updates can see fields from both. Count extra requests and check that deletion and expiry still force a miss.
3. Medium impact on latency. Serializing HTTP would block independent refreshes. Limit coordination to local publication and measure the cost on ordinary hits and writes. Keep the existing conditional adapter contract.

### Observations and changes

For n pairs of forced refreshes with no retries, define repair requests as provider calls minus 2n. The child stops before the write. The parent starts the newer refresh and reads once after both calls. A socket releases the child before a conflicting lock request or after an independent write. This schedules the race without sleeps. Each child has its own WebMock registry. For n = 3, the parent made 6 calls before and 3 after. Each of the 3 children supplied one response. Total calls fell from 9 to 6. The test measures this schedule only.

The publication lock alone fixed the delayed writer. Two additional failures required broader coordination.

- Deleting a previous registration just before another process renamed its replacement removed the target directory. The writer received Errno::ENOENT. Registration and explicit invalidation now take the same exclusive directory lock as publication.
- A reader evicting an expired file could unlink a fresh replacement. The test advances the reader clock and stops the process immediately after deletion. The following caller previously fetched a repair response. A shared lock now excludes writers during reads and permits other readers.
- Timing out during lock acquisition left an open descriptor. Closing it in ensure releases the lock even on that path. Unsupported directory locks use the portable protocol. Exceptions from the operation itself propagate without replay.

A directly wrapped local Rails FileStore now uses one lock per cache operation on a stable directory. No lock spans the HTTP call or the time between registration and publication. A successful locked force refresh replaces one marker without deleting it first. A failed forced registration clears the previous marker while still locked. On an unlocked adapter deletion stays first. A grouped read that observes a result from one generation and a marker from another can repeat the pair once. Eligibility still requires a matching scope, generation and lifetime. Two consecutive mismatches require a fresh request.

The source of the directory removal is the interaction of separate file operations in this integration. The library previously assumed that individual atomic replacements also coordinated deletion. No dependency change was needed. No persistent lock files, new identifiers, live traffic or product UI are involved. The operator guidance is in the README. A visual UI review does not apply to the library.

### Reproduction

The initial copy at 22:48:25 EET was made with `mkdir -p tmp/writers/open; cp -R lib tmp/writers/open/`. It includes changes from the previous audit on top of cbf2a6c. A bare revision lacks those changes. The final focused selection failed 6 of 33 examples against the opening copy and passed 33 of 33 in the working tree. These include resource and interruption checks as well as request counts.

```sh
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks/concurrent_writers_spec.rb spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/jwks spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/federation/signed_jwks_spec.rb spec/omniauth_openid_federation/strategy/resolve_jwks_for_validation_spec.rb spec/omniauth_openid_federation/cache_adapter_spec.rb
GEM_PATH="$PWD/vendor/bundle/ruby/4.0.0:$(gem env gempath)" BUNDLE_GEMFILE=gemfiles/rails72.gemfile POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec spec/omniauth_openid_federation/jwks spec/omniauth_openid_federation/cache_spec.rb spec/omniauth_openid_federation/federation/signed_jwks_spec.rb spec/omniauth_openid_federation/strategy/resolve_jwks_for_validation_spec.rb spec/omniauth_openid_federation/cache_adapter_spec.rb
bundle exec appraisal rails8 -- bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml
RUBOCOP_CACHE_ROOT=tmp/writers make lint
git diff --check
```

The broader selection passed 269 examples each under Rails 8 and 7.2. The first `bundle exec appraisal rails72 rspec` attempt lacked three installed Rails gems. The Rails 7.2 command above uses the checkout's existing vendor gems. Restored Bundler's incidental lockfile edits after running it. The five Rails 8 workers passed all 100 spec files. Merged the five current fragments while a previous serial fragment was temporarily moved aside, then restored that file. Coverage was 4537/4865 lines (93.26%), including 100/102 in provider_cache.rb and 72/74 in cache_adapter.rb. RuboCop passed 207 files and RBS validation passed. The whitespace check passed.

Opening replay from the local snapshot:

```sh
set -e
git archive cbf2a6c app config .rspec | tar -xf - -C tmp/writers/open
mkdir -p tmp/writers/open/spec/omniauth_openid_federation/jwks
cp -R spec/support spec/spec_helper.rb spec/rails_helper.rb tmp/writers/open/spec/
cp spec/omniauth_openid_federation/jwks/concurrent_writers_spec.rb spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb tmp/writers/open/spec/omniauth_openid_federation/jwks/
export BUNDLE_GEMFILE="$PWD/gemfiles/rails8.gemfile"
cd tmp/writers/open
POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec -Ilib spec/omniauth_openid_federation/jwks/concurrent_writers_spec.rb spec/omniauth_openid_federation/jwks/refresh_order_spec.rb spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb
```

### Pressure measurements

2026-12-19, 22:49:27 to 22:57:19 EET, arm64 macOS, Ruby 4.0.10, ActiveSupport 8.1.4.1. The single process probe isolates the ordinary cost of coordination. The separate fork tests count avoided requests. No live source is contacted. Network bytes are outside scope. CPU is process time, a proxy for work. Energy was not measured.

```sh
BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SCENARIO=baseline BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SCENARIO=stress BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SCENARIO=propose BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SCENARIO=gate BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SAMPLES=9 SCENARIO=gate BUNDLE_GEMFILE=gemfiles/rails8.gemfile STORE=file bundle exec ruby benchmarks/provider_refresh.rb
SCENARIO=gate ruby benchmarks/provider_refresh.rb
gem build omniauth_openid_federation.gemspec --output tmp/writers/base.gem
gem build omniauth_openid_federation.gemspec --output tmp/writers/final.gem
wc -c tmp/writers/{base,final}.gem
```

Calibration separated p95 values 19 and 57 ns. The initial 100-operation warmup measured refresh and hit p95 of 3646000 and 271000 ns, 217.412 ms wall and 174.207 ms CPU. One operation forces a four-key refresh and verifies the subsequent hit. The baseline uses 20 operations, other loads 80. The meter rejects incorrect responses or more than two retained files.

Use the median across five samples per series, with a minimum of three. Proposal is median times 1.15. In refresh ns, hit ns, wall ms, CPU ms, allocated objects and retained file bytes, the initial proposal was 2204550, 207000, 147.491, 137.736, 43427 and 390 rounded. Initial limits were 2200000, 205000, 147, 137, 43000 and 380. After cycle 7 the proposal was 1173000, 189750, 81.029, 80.823, 35515 and 390 rounded. Given the timing variation, tightened to 1400000, 205000, 105, 100, 34000 and 380 for cycle 8 onward. No limits increased.

### Iterations

Each cycle used the file gate and the focused selection above as it grew. New schedules ran before the respective fixes.

1. Repair requests. Serialized result publication. Timing passed. The three pairs no longer needed repairs. The split read still failed (25/26).
2. Repair requests. Rechecked a mismatched pair once. Passed 26/26 and timing.
3. Allocations. Moved the second snapshot off the normal read path. Passed 26/26 and reduced allocations by 80 per batch.
4. Failed registrations. Included registration and deletion in the critical sections after reproducing the rename failure. Passed 27/27 and timing.
5. Repair requests. Protected expiry eviction. Passed 28/28. Hit latency exceeded the limit.
6. Hit latency. Opened the directory directly without a preceding stat. Passed 28/28 but missed hit, wall and CPU limits. The repeat passed and the batch allocated 240 fewer objects. Retained pending final measurement.
7. Refresh latency. Replaced the registration directly under lock, saving a deletion per successful forced refresh. Rejected writes still invalidate. Passed 30/30 and timing.
8. Blocked readers. Enabled parallel shared reads after observing a blocked second reader. Passed 31/31. Hit time exceeded the limit.
9. Hit latency. Resolved the file cache path once per adapter. Passed 31/31 and timing. No isolated speedup claimed.
10. Allocations. Forwarded lock state via yield. Passed 31/31 and timing. Allocation count did not change. Kept the explicit false value on the portable path.
11. Leaked handles. Moved cleanup around lock acquisition after the interruption test failed. Passed 33/33 and timing.

The opening and final libraries ran in alternating order with the same probe. Opening runs priorA and priorB used SCENARIO=measure in the saved copy. FinalA and finalB exceeded hit p95 at 216000 and 206000 ns. FinalC passed. Three more runs with nine samples each passed unchanged limits. Hit p95 varied from 178000 to 204000 ns in those confirmations, near the 205000 ns limit. The earlier memory gate once missed both stages after cycle 4. The final memory gate passed at 5000 and 4000 ns. The two gem builds measured 119808 and 120320 bytes.

Stop after eleven cycles. Forced refresh costs and allocation counts improved on this fixture. File hits have an additional lock operation and timing remains variable. No evidence supports a production request rate or latency estimate. Further changes to the lock scope require measurements from the deployment.

### Samples

Each run header gives label, operations per sample and process lifetime peak RSS in bytes from resource.getrusage(RUSAGE_CHILDREN) for a fresh invocation including fixtures. RSS is observational. Each sample gives refresh p95 ns, hit p95 ns, wall ms, CPU ms, allocated objects and retained file bytes. Slashes separate samples.

```text
baseline 20 46432256
1793000 248000 31.786 31.669 9443 338 / 1762000 164000 30.878 30.823 9443 338 / 1489000 144000 27.958 27.851 9443 339 / 1842000 155000 32.081 31.997 9443 338 / 1826000 158000 31.567 31.526 9443 339
stress 80 46743552
1725000 206000 110.666 110.497 37763 338 / 5983000 183000 177.741 119.620 37763 339 / 1883000 164000 113.968 113.716 37763 339 / 1827000 161000 121.429 114.217 37763 338 / 1919000 186000 131.408 113.181 37763 339
propose 80 46481408
1707000 165000 116.577 115.738 37763 337 / 8732000 180000 172.745 116.448 37763 339 / 1917000 211000 120.825 120.200 37763 338 / 1886000 177000 128.253 119.770 37763 339 / 2110000 182000 139.512 119.954 37763 339
1 80 47104000
2169000 186000 135.051 125.677 37923 339 / 1948000 190000 126.014 125.389 37923 339 / 9604000 189000 192.468 125.112 37923 338 / 1785000 167000 126.391 125.617 37923 338 / 1990000 186000 132.962 124.804 37923 339
2 80 46579712
1907000 174000 118.022 117.476 38003 338 / 1929000 179000 137.272 117.121 38003 338 / 2075000 194000 143.346 128.542 38003 339 / 2140000 191000 148.972 121.410 38003 339 / 1958000 217000 135.858 127.189 38003 339
3 80 47202304
1619000 142000 112.889 112.696 37923 339 / 1724000 146000 121.653 117.868 37923 338 / 5622000 179000 167.638 119.155 37923 338 / 1902000 184000 124.354 118.127 37923 338 / 1827000 180000 124.446 117.155 37923 337
4 80 46759936
1959000 156000 138.500 120.695 38243 338 / 1783000 163000 119.581 119.398 38243 339 / 8813000 168000 180.144 122.601 38243 339 / 1943000 189000 128.943 121.191 38243 339 / 1777000 167000 125.317 117.475 38243 339
5 80 46530560
1870000 221000 129.298 128.883 38483 339 / 1972000 212000 133.921 132.535 38483 339 / 2022000 255000 127.027 125.671 38483 339 / 1902000 208000 133.062 131.706 38483 338 / 2017000 255000 142.422 140.599 38483 339
6 80 46907392
2026000 229000 160.702 144.449 38243 339 / 1952000 235000 149.437 148.793 38243 338 / 1830000 232000 126.753 126.464 38243 337 / 1935000 249000 148.809 147.767 38243 339 / 1877000 240000 135.157 134.811 38243 339
repeat6 80 46841856
1864000 183000 119.786 119.316 38243 338 / 1728000 180000 116.402 115.792 38243 339 / 1871000 176000 117.930 117.546 38243 337 / 1843000 202000 119.458 119.087 38243 339 / 1769000 201000 117.866 117.510 38243 339
7 80 47022080
1075000 185000 75.275 74.543 30883 339 / 957000 153000 70.528 70.208 30883 337 / 1024000 211000 71.773 71.269 30883 338 / 938000 151000 68.614 68.405 30883 339 / 976000 165000 69.835 69.673 30883 338
revised 80 47185920
1022000 179000 70.578 70.285 30883 338 / 1012000 167000 70.460 70.281 30883 338 / 989000 160000 69.765 69.586 30883 339 / 1025000 165000 73.295 73.066 30883 339 / 1020000 159000 70.199 69.969 30883 339
8 80 46415872
1101000 215000 81.863 81.578 30883 338 / 1002000 184000 76.592 76.435 30883 337 / 1157000 261000 78.606 77.947 30883 339 / 1159000 229000 81.541 78.895 30883 339 / 1283000 191000 81.012 79.798 30883 339
9 80 46759936
1098000 172000 71.246 70.976 30883 339 / 982000 158000 67.389 67.291 30883 338 / 1012000 163000 68.939 68.725 30883 339 / 1000000 165000 70.524 70.236 30883 338 / 1065000 176000 72.368 72.018 30883 338
10 80 47071232
1001000 162000 71.153 70.880 30883 339 / 994000 157000 70.006 69.811 30883 337 / 978000 162000 72.053 71.835 30883 339 / 961000 172000 71.117 70.852 30883 339 / 1003000 159000 72.388 72.198 30883 339
11 80 46841856
1146000 189000 88.427 87.517 30883 339 / 1107000 203000 86.580 86.061 30883 339 / 1169000 202000 85.260 84.460 30883 339 / 1111000 200000 75.596 75.250 30883 338 / 1016000 188000 75.152 74.814 30883 340
priorA 80 47267840
1669000 165000 118.730 118.501 37763 338 / 1810000 169000 120.527 119.694 37763 339 / 3404000 275000 161.184 129.893 37763 339 / 1912000 160000 116.237 113.220 37763 340 / 2200000 238000 127.837 126.136 37763 339
finalA 80 46628864
1239000 216000 91.763 91.358 30883 339 / 1271000 226000 88.996 88.664 30883 339 / 1059000 188000 80.986 80.855 30883 339 / 2217000 426000 107.141 99.094 30883 339 / 1138000 195000 83.394 83.197 30883 339
finalB 80 47038464
1137000 209000 82.499 82.310 30883 339 / 1082000 206000 81.934 81.797 30883 339 / 1022000 185000 76.940 76.786 30883 339 / 1023000 178000 76.363 76.186 30883 338 / 1189000 213000 87.048 86.616 30883 338
priorB 80 46710784
1809000 199000 131.198 130.032 37763 338 / 1643000 157000 116.664 116.260 37763 339 / 1617000 146000 112.910 112.606 37763 339 / 1678000 162000 116.436 115.760 37763 338 / 1795000 171000 119.075 118.005 37763 339
finalC 80 46432256
1125000 206000 75.317 75.106 30883 340 / 1136000 194000 75.823 75.599 30883 338 / 978000 163000 72.630 72.421 30883 340 / 1055000 177000 74.944 74.776 30883 339 / 1181000 186000 77.895 76.216 30883 339
confirm1 80 46809088
1184000 211000 77.094 76.952 30883 338 / 1152000 208000 80.684 80.500 30883 338 / 1037000 217000 74.960 74.707 30883 338 / 1114000 176000 75.441 75.312 30883 339 / 1050000 180000 76.682 76.575 30883 339 / 1195000 198000 77.131 76.494 30883 338 / 1090000 198000 76.332 76.071 30883 339 / 1445000 204000 100.147 78.304 30883 339 / 1204000 212000 83.710 82.444 30883 338
confirm2 80 46874624
1134000 176000 73.483 73.398 30883 339 / 1069000 178000 75.968 75.849 30883 338 / 972000 171000 71.731 71.553 30883 339 / 2091000 236000 87.272 82.731 30883 339 / 1259000 200000 85.551 85.216 30883 339 / 1003000 183000 72.082 71.950 30883 338 / 1061000 203000 77.498 76.896 30883 338 / 1111000 168000 75.455 75.387 30883 338 / 988000 162000 72.237 72.141 30883 339
confirm3 80 46219264
1124000 191000 78.071 77.960 30883 338 / 1010000 173000 74.839 74.671 30883 339 / 958000 160000 71.810 71.730 30883 338 / 1065000 210000 77.654 77.083 30883 339 / 1127000 180000 73.074 72.974 30883 339 / 1069000 202000 81.077 80.802 30883 338 / 1121000 193000 79.921 79.660 30883 339 / 1025000 182000 76.877 76.753 30883 339 / 1176000 197000 78.537 78.292 30883 339
```

## Next

- Measure wait time when unrelated providers share the same directory. Locks cover all participating file cache slots. Direct store cleanup, other programs and replacement of the directory do not follow this protocol.
- Count requests from simultaneous cold starts separately. Each miss can still initiate its own request and the rate limiter is best effort. Use a dedicated test cache before making claims about a distributed deployment.

## Source

- [Earlier ordering schedules](20261219222612_provider-refresh-order.md)
- [Provider refresh design](../../rfcs/0007-provider-key-refresh.md#overlapping-refreshes)
- [Concurrent schedules](../../spec/omniauth_openid_federation/jwks/concurrent_writers_spec.rb) and [adapter checks](../../spec/omniauth_openid_federation/jwks/provider_cache_adapter_spec.rb)
- [Local meter](../../benchmarks/provider_refresh.rb) and [limits](../../benchmarks/provider_file_limits.json)
- [Change record](../changelogs/20261219225709_shared-provider-file-cache.md)
