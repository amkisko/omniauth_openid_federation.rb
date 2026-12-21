# Metadata policy results on a bounded input set

## Participants

Andrei Makarov (@amkisko)

## Decisions

Compare the public merger at 56583b5 with [OpenID Federation 1.0 final, section 6.1.3](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.3). The local HTML and XML identify themselves as drafts 44 and 45 respectively. Use synthetic subordinate statement hashes. Each pair below lists the superior rule first. Compare array members without depending on order.

## Effects

At 56583b5 the [merger spec](../../spec/omniauth_openid_federation/federation/metadata_policy_merger_spec.rb) passed, including an example that expected a disjoint subset_of input to raise. The following differences are reproducible at the [merger](../../lib/omniauth_openid_federation/federation/metadata_policy_merger.rb). Each count measures input pairs. Multiple pairs can expose the same defect.

- subset_of differed for 2 of 9 pairs. Combining [a] and [b] returned [b]. Their intersection is [].
- superset_of differed for 4 of 9 pairs. Combining [a] and [b] returned [b]. Their union contains both values.
- essential differed for 1 of 4 pairs. Combining true and false returned false. Logical OR gives true.
- add and one_of each matched all 9 pairs on fresh instances. A disjoint one_of must produce a policy error.
- [Application](../../lib/omniauth_openid_federation/federation/metadata_policy_merger.rb) differed on 4 of the 6 rows in [Table 1](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.3.1.8). With [a,b,c] allowed, [a,e] should become [a] and [d,e] should become [] for either essential setting. Each raised ValidationError. Both absent-field rows matched. [Final metadata validity](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.4.2) is a separate check. An empty array may be invalid for a particular field.

A separate lifecycle check used conflicting one_of rules on one instance. The first call raised ValidationError. The second returned the first rule alone. [merge_policies](../../lib/omniauth_openid_federation/federation/metadata_policy_merger.rb) at 56583b5 assigned the cached hash before the merge could fail. The [strategy](../../lib/omniauth_openid_federation/strategy/endpoint_resolution.rb) creates a merger for each resolution. The reuse result is specific to repeated calls on one merger.

These are observed library results with high confidence. I rate the policy differences medium priority for interoperability and the reuse case low priority given the single call in the strategy. The probe used no provider, tokens, personal data or network requests. It did not measure deployment behavior or resource cost.

## Reproduction

The original 26 examples passed with `POLYRUN_COVERAGE_DISABLE=1 bundle exec appraisal rails8 rspec spec/omniauth_openid_federation/federation/metadata_policy_merger_spec.rb`. The initial probe covered all ordered pairs of nonempty subsets of {a,b} and both Boolean values. The [executable laws](../../spec/omniauth_openid_federation/federation/metadata_policy_laws_spec.rb) supersede the probe. They include empty operands and a third statement, so the input counts differ.

## Next

The [implementation and pressure record](../issues/20261219115702_federation-contract-pressure.md) supersedes the open work here. It includes a signed strategy request and the behavior of alternative paths.

## Source

[Project RFC 0004](../../rfcs/0004-trust-chain-and-entity-statements.md) defines the strategy's use of metadata policy. [Section 6.1.4.1](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.4.1) defines resolution order.
