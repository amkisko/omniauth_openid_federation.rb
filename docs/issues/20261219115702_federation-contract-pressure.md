# Federation contract regression and pressure runs

## Participants

Andrei Makarov (@amkisko)

## Decisions

Use [RFC 0004](../../rfcs/0004-trust-chain-and-entity-statements.md) and [the final operator definitions](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.3.1) as the reference for the [pilot](../plans/20261219114251_executable-contracts.md). Derive expected set membership independently of Ruby array operators. Compare the resolver against explicit simple paths on all 64 subgraphs of six ordered edges, with a separate shorter-path case at the depth limit. Model sequential callbacks with one shared session and cache deadlines in integer seconds.

## Effects

Findings in order of impact, observed with high confidence on local fixtures.

1. Medium interoperability impact at the strategy boundary. A signed intermediate statement marked userinfo_endpoint optional after the anchor made it essential. The request produced a provider redirect with the field missing. The revised strategy reaches the configured failure app in that case and redirects when the field is present. The failure app in this test returns 401. This establishes no authenticated session or production exposure. Apply the full rules to the complete metadata before selecting endpoints. The earlier projection also dropped a present scopes_supported field.
2. Medium impact on resolved values. See the [original counterexamples](20261219114250_metadata-policy-operator-results.md). Preserve empty intersections, combine lower bounds and check combinations at every merge. The immediate superior's overrides apply first to existing entity types, per [section 3.1.1](https://openid.net/specs/openid-federation-1_0-final.html#section-3.1.1). Test false, absent values, overrides, unknown critical operators, string keys, symbols and indifferent keys separately. The merger implements operator semantics. A host using resolved metadata remains responsible for the constraints of the field and the profile it supports.
3. Medium availability impact on path resolution. The first valid edge could lead to a cycle or a depth limit. The earlier walk stopped there. Search hints in order with a path stack, remember the shortest validated prefix to each issuer and revisit it only with more depth available. The limit includes the leaf. Reuse each configuration and each directed edge result only during that resolution. In the repeated-hint fixture the first edge, failed edge, direct edge and anchor configuration each received one HTTP request. The earlier resolver stopped before the direct edge. Exploring alternatives can increase total requests. For V distinct entities and E distinct directed edges the per-resolution fetch budget is at most V + E logical fetches before transport retries. The depth limit does not bound graph width.
4. Low impact on repeated calls. A failed merge exposed a partial result on reuse. A second resolution reused the first traversal's visited set. Publish only completed snapshots and keep traversal state local. The tests also mutate a returned result and verify that the next call is independent.

The callback rejected a mismatched state, accepted the matching one and rejected a second use with one token request. The signed publication checks cover the second before and the instant of the earlier of two deadlines. Both behaviors passed before implementation. No production changes to those paths.

The scope is the Ruby library and its local Rack consumer. Tests use synthetic sessions and signed fixtures. WebMock blocks live IO. The host chooses trust anchors, failure responses and session storage. Existing failure notifications can carry request context and entity identifiers. The benchmark emits numeric samples only. No change to telemetry. No external provider, concurrent session store, host logs, deployment, device, model, UI or release infrastructure was assessed.

### Regression evidence

- The initial 13 laws gave 12 failures. The expanded run gave 21 failures in 72 examples. Three resolver failures remained after the first policy changes. Further cases caught aliasing, duplicate names, malformed inputs and incomplete metadata. The graph oracle initially ordered two hints differently from the fixture. The explicit edge list now states the intended order. No production change for that test error.
- The final focused set gave 34 failures in 86 examples against 56583b5 and 0 in 86 with the changes. Counts measure examples. Several examples can expose one defect.
- `RUBOCOP_CACHE_ROOT=tmp/laws make lint` passed 198 files and RBS validation. The new signatures describe the statement objects returned by the resolver and accepted hash key types.
- `bundle exec appraisal rails8 -- bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml` passed all five workers on 95 spec files. The first coverage merge included a stale serial fragment. Temporarily moving it aside for the repeat and restoring it afterwards gave 4366 of 4689 lines covered across 71 files using five fresh fragments. The merger covered 87/87, operators 88/89 and resolver 123/127.
- `gem build omniauth_openid_federation.gemspec --output tmp/laws/base.gem` and the same command with final.gem built local packages of 116224 and 116736 bytes. No release.

The replay used the archived library with the current spec support and final cases. Bundler loaded the same version constant as the archive, producing a duplicate version warning. The failures ran against the archived library. Run these commands from the root with a fresh temporary directory for the replay.

```bash
POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb spec/omniauth_openid_federation/federation/metadata_policy_merger_spec.rb spec/omniauth_openid_federation/strategy/trust_chain_policy_spec.rb spec/omniauth_openid_federation/strategy/identity_binding_spec.rb spec/omniauth_openid_federation/served_jwks_spec.rb
mkdir -p tmp/laws/original
git archive 56583b5 lib | tar -xf - -C tmp/laws/original
(
git archive 56583b5 app config .rspec | tar -xf - -C tmp/laws/original
mkdir -p tmp/laws/original/spec/omniauth_openid_federation/strategy tmp/laws/original/spec/omniauth_openid_federation/federation
cp -R spec/support spec/spec_helper.rb spec/rails_helper.rb tmp/laws/original/spec/
cp spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb spec/omniauth_openid_federation/federation/metadata_policy_merger_spec.rb tmp/laws/original/spec/omniauth_openid_federation/federation/
cp spec/omniauth_openid_federation/strategy/trust_chain_policy_spec.rb spec/omniauth_openid_federation/strategy/identity_binding_spec.rb tmp/laws/original/spec/omniauth_openid_federation/strategy/
cp spec/omniauth_openid_federation/served_jwks_spec.rb tmp/laws/original/spec/omniauth_openid_federation/
export BUNDLE_GEMFILE="$PWD/gemfiles/rails8.gemfile"
cd tmp/laws/original
POLYRUN_COVERAGE_DISABLE=1 bundle exec rspec -Ilib spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb spec/omniauth_openid_federation/federation/metadata_policy_merger_spec.rb spec/omniauth_openid_federation/strategy/trust_chain_policy_spec.rb spec/omniauth_openid_federation/strategy/identity_binding_spec.rb spec/omniauth_openid_federation/served_jwks_spec.rb
)
```

### Pressure measurements

2026-12-19, 09:45-09:57 UTC, Ruby 4.0.10 arm64-darwin24. Started at 56583b5. A parallel guidance update moved HEAD to cbf2a6c without changing the product. See the [run instructions](../../spec/README.md#federation-contracts) for the fixture and gate. The Ruby meter calibrated separate p95 values of 19 and 57 ns. Its 100-operation comparison measured 43000 and 11000 ns versus 3.436 ms wall and 3.399 ms CPU. The fixture stays in memory with no persistent growth. Network is not_in_scope. Process CPU is a proxy for energy. Peak RSS covers one process including calibration and all five samples, never an individual stage.

The baseline and stress labels below are base and stress for the original, fixed0 and fixed1 for the first corrected version. Use SCENARIO=baseline and SCENARIO=stress respectively. Each numbered row uses SCENARIO=gate followed by `POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb`. All 22 examples passed on each iteration. Medians for the initial corrected stress batch were 31000 ns merge, 6000 ns apply, 65.562 ms wall, 65.290 ms CPU and 354000 allocations. Tighten the default 1.15 times median proposal to [27000, 6000, 60, 60 and 240000](../../benchmarks/metadata_policy_limits.json) respectively. Keep the existing separate signing limits.

1. Allocations. Check duplicate aliases without allocating a name map. Over allocation limit.
2. Allocations. Skip empty list work for missing critical declarations. Over allocation limit.
3. Allocations. Merge in place inside the unpublished accumulator. Over allocation limit.
4. Allocations. Use transform_values for snapshots. Pass.
5. Merge p95. Skip combination checks for a single validated operator. Pass.
6. Allocations. Copy surviving values once at the end of resolution. Pass.
7. Merge p95. Normalize operator names together and detect collapsed keys by size. Pass. No distinct timing gain.
8. Allocations. Check the scope symbol directly. Pass.
9. Apply p95. Resolve a field symbol once. Pass.
10. Apply p95. Read constraint bounds once. Pass. No distinct timing gain.

After additional input checks, final1, final2 and final3 exceeded both stage limits and wall time. CPU and allocations remained within budget. Final0 was a baseline between those gates. The unrelated `SCENARIO=gate LOAD=L1 SAMPLES=5 bundle exec ruby benchmarks/cooker.rb` also exceeded its wall limit at 0.535643 s, then passed at 0.343434 s. `SCENARIO=calibrate bundle exec ruby benchmarks/cooker.rb` had passed with 3, 2534, 7517 and 15778 microseconds. The cause of the timing variation remains uncertain.

Alternate the original (prior) and corrected (paired) runs in the recorded order. For the original, copy the same benchmark and limits into the archived checkout. Pairs 4-6 repeat the comparison after updating the synthetic issuer name. All six corrected runs passed. All six originals exceeded the allocation limit. The final direct `SCENARIO=gate ruby benchmarks/metadata_policy.rb` passed at 20000 and 4000 ns, 46.316 ms wall, 46.194 ms CPU and 178000 allocations. Stop after ten cycles and the paired checks. Further timing changes of one clock tick are hard to distinguish. Keep this gate local. No claim about lower RSS or production latency.

Raw rows give label, operations, process peak bytes and five samples separated by slashes. Each sample gives merge p95 ns, apply p95 ns, wall ms, CPU ms and allocated objects. Times rounded to 0.001 ms. The local wrapper ran the Ruby command once per label and collected the child's peak with Python resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss on macOS. A standalone equivalent for a gate run follows.

```sh
SCENARIO=gate python3 -c 'import resource, subprocess, sys
run = subprocess.run(["ruby", "benchmarks/metadata_policy.rb"])
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
sys.exit(run.returncode)'
```

```text
base 500 20119552 25000 6000 15.336 15.139 113500 / 23000 5000 14.232 14.136 113500 / 39000 6000 16.476 14.695 113500 / 42000 6000 14.843 14.453 113500 / 32000 6000 15.087 14.537 113500
stress 2000 20168704 35000 5000 55.35 54.731 454000 / 19000 4000 52.657 52.393 454000 / 24000 5000 55.855 55.49 454000 / 24000 5000 55.607 54.807 454000 / 25000 5000 56.09 55.37 454000
fixed0 500 20709376 32000 6000 17.418 16.982 88500 / 40000 6000 17.37 17.043 88500 / 54000 8000 18.399 17.799 88500 / 34000 6000 17.53 16.923 88500 / 29000 6000 15.956 15.893 88500
fixed1 2000 20234240 30000 6000 64.791 64.402 354000 / 31000 6000 65.562 65.29 354000 / 31000 6000 65.961 65.39 354000 / 30000 6000 65.122 64.66 354000 / 32000 6000 66.268 65.899 354000
1 2000 20267008 27000 5000 61.085 60.987 304000 / 24000 5000 59.884 59.834 304000 / 24000 5000 59.42 59.388 304000 / 25000 5000 59.941 59.883 304000 / 25000 5000 59.294 59.218 304000
2 2000 20217856 27000 5000 59.702 59.6 288000 / 27000 5000 58.623 58.523 288000 / 28000 5000 58.754 58.655 288000 / 26000 5000 60.122 59.965 288000 / 26000 5000 60.599 60.377 288000
3 2000 20037632 27000 5000 59.569 59.474 264000 / 25000 5000 58.265 58.211 264000 / 26000 5000 59.058 58.94 264000 / 26000 5000 59.04 58.917 264000 / 26000 5000 60.679 60.097 264000
4 2000 20627456 26000 5000 55.01 54.925 220000 / 26000 5000 54.329 54.231 220000 / 26000 5000 54.131 54.059 220000 / 27000 5000 55.014 54.929 220000 / 26000 5000 54.937 54.831 220000
5 2000 20414464 23000 5000 48.406 48.356 220000 / 23000 4000 48.468 48.386 220000 / 23000 4000 48.331 48.241 220000 / 23000 5000 48.225 48.161 220000 / 23000 5000 49.283 49.196 220000
6 2000 20856832 21000 5000 45.879 45.775 182000 / 20000 4000 44.326 44.249 182000 / 22000 5000 46.878 46.688 182000 / 21000 5000 45.115 44.997 182000 / 21000 5000 45.479 45.366 182000
7 2000 20430848 21000 5000 45.315 45.23 182000 / 21000 5000 45.659 45.562 182000 / 21000 5000 46.024 45.81 182000 / 20000 4000 45.709 45.556 182000 / 20000 4000 44.846 44.787 182000
8 2000 20529152 20000 5000 45.782 45.658 174000 / 21000 5000 46.589 46.216 174000 / 20000 5000 45.013 44.823 174000 / 21000 5000 46.413 46.147 174000 / 20000 5000 45.411 45.345 174000
9 2000 20561920 21000 5000 45.93 45.843 174000 / 20000 4000 44.832 44.711 174000 / 20000 4000 44.726 44.65 174000 / 20000 4000 44.892 44.825 174000 / 20000 4000 44.636 44.597 174000
10 2000 21299200 18000 4000 44.86 44.784 174000 / 19000 4000 44.941 44.757 174000 / 19000 4000 44.595 44.498 174000 / 18000 4000 44.649 44.473 174000 / 20000 4000 45.127 45.0 174000
final1 2000 20627456 46000 10000 77.296 60.995 178000 / 20000 5000 50.577 48.75 178000 / 38000 9000 66.007 51.731 178000 / 51000 13000 153.51 58.386 178000 / 22000 6000 51.863 50.24 178000
final0 500 20840448 18000 4000 12.971 12.318 44500 / 18000 4000 11.671 11.671 44500 / 87000 10000 25.967 14.825 44500 / 73000 12000 22.898 15.33 44500 / 102000 16000 22.405 15.774 44500
final2 2000 20578304 42000 9000 63.021 56.159 178000 / 37000 8000 57.284 50.752 178000 / 49000 11000 97.151 59.881 178000 / 41000 9000 94.061 55.545 178000 / 54000 10000 95.852 61.587 178000
final3 2000 20971520 39000 9000 111.338 54.785 178000 / 76000 13000 97.879 68.352 178000 / 42000 10000 83.252 56.89 178000 / 50000 11000 113.38 61.076 178000 / 40000 10000 89.296 57.165 178000
prior1 2000 20250624 22000 5000 53.061 52.949 454000 / 23000 5000 53.346 53.21 454000 / 50000 9000 63.372 59.216 454000 / 41000 5000 55.009 54.259 454000 / 25000 5000 53.243 53.18 454000
paired1 2000 20512768 21000 5000 46.97 46.822 178000 / 20000 5000 45.786 45.661 178000 / 19000 4000 45.681 45.607 178000 / 18000 4000 44.958 44.841 178000 / 20000 5000 46.062 45.987 178000
paired2 2000 21315584 19000 5000 47.565 46.489 178000 / 19000 4000 45.054 44.939 178000 / 19000 4000 45.348 45.27 178000 / 20000 5000 45.611 45.502 178000 / 21000 5000 45.802 45.706 178000
prior2 2000 20185088 23000 5000 52.209 52.062 454000 / 24000 5000 52.498 52.342 454000 / 23000 5000 52.231 52.115 454000 / 23000 5000 51.872 51.748 454000 / 23000 5000 52.771 52.557 454000
prior3 2000 20185088 23000 5000 52.51 52.425 454000 / 24000 5000 52.179 52.105 454000 / 24000 5000 52.7 52.574 454000 / 23000 4000 52.542 52.467 454000 / 23000 5000 52.74 52.642 454000
paired3 2000 21053440 20000 4000 45.803 45.724 178000 / 21000 5000 46.266 46.096 178000 / 20000 5000 46.02 45.931 178000 / 18000 4000 45.018 44.946 178000 / 20000 5000 46.204 46.095 178000
prior4 2000 20185088 27000 5000 51.801 51.704 454000 / 27000 5000 51.679 51.582 454000 / 25000 5000 51.367 51.259 454000 / 28000 5000 51.443 51.331 454000 / 24000 5000 52.397 52.282 454000
paired4 2000 20529152 21000 5000 45.795 45.729 178000 / 21000 5000 46.423 46.323 178000 / 21000 5000 46.111 46.037 178000 / 21000 5000 46.51 46.383 178000 / 21000 5000 45.758 45.667 178000
paired5 2000 20447232 20000 4000 45.537 45.461 178000 / 21000 5000 45.925 45.826 178000 / 19000 4000 45.547 45.411 178000 / 21000 5000 46.039 45.888 178000 / 39000 9000 67.679 56.854 178000
prior5 2000 20185088 19000 4000 52.146 52.066 454000 / 19000 4000 51.913 51.902 454000 / 19000 4000 52.142 52.124 454000 / 43000 5000 69.54 55.129 454000 / 67000 10000 130.749 70.767 454000
prior6 2000 20414464 23000 5000 54.205 53.966 454000 / 23000 5000 54.328 54.049 454000 / 22000 5000 54.118 53.933 454000 / 23000 5000 54.476 54.299 454000 / 43000 6000 69.952 57.011 454000
paired6 2000 20709376 20000 5000 48.274 47.956 178000 / 18000 4000 46.906 46.739 178000 / 20000 5000 47.366 47.179 178000 / 21000 5000 48.194 47.961 178000 / 19000 4000 46.692 46.609 178000
```

## Next

Review the release note for hosts that rely on the previous subset_of exception. Before adopting a graph-wide fetch limit, measure the breadth and transport retry policy in the host federation. The tests do not promise recovery across concurrent session writes.

## Source

- [Engineering change](../changelogs/20261219115702_metadata-policy-and-trust-paths.md)
- [Merger laws](../../spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb)
- [Strategy and graph fixtures](../../spec/omniauth_openid_federation/strategy/trust_chain_policy_spec.rb)
- [Policy benchmark](../../benchmarks/metadata_policy.rb)
