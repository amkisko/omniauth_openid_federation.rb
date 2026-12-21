# Executable contracts for federation behavior

## Decisions

Start with [metadata policy](../issues/20261219114250_metadata-policy-operator-results.md). A small set of rules exposed differences that the current examples missed. Keep the rules beside the behavior specs. Leave delegation, logging and simple accessors to ordinary examples and type declarations.

## What to specify

Write the input domain, expected result or error, and observable effects before deriving cases. Use an independent source for the expected answer. A translation of a Ruby branch can reproduce its mistake.

For a fixed entity type and field, let A and B be finite sets of distinct strings supplied by two statements with the same operator. Let X be a present array of distinct strings. In the following Ruby notation, & means intersection and | means union.

- merge(subset_of, A, B) = A & B, including [].
- merge(superset_of, A, B) = A | B.
- merge(one_of, A, B) = A & B when nonempty. Otherwise the result is a policy error.
- apply(subset_of, A, X) = X & A when this is the only operator.
- For booleans p and q, merge(essential, p, q) = p || q.

Swapping A and B preserves the result of each listed merge. Preserve [resolution and application order](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.4) for a chain. A missing operator, an absent parameter, false, null and [] need distinct cases. Repeating a failed merge on unchanged inputs should fail again. That last rule is a proposed Ruby object contract.

## Next

The [implementation record](../issues/20261219115702_federation-contract-pressure.md) tracks the results of this pilot.

1. Reproduce the [baseline](../issues/20261219114250_metadata-policy-operator-results.md#reproduction). Translate the smallest distinguishing examples into RSpec using public hash inputs. Run them before any fix. Keep a passing control for each error case. Retain the small Cartesian product only where it catches a case that a simpler example misses.
2. Separate merge, application and field validity. Check the [standard examples](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.3.1.8) independently of a field such as redirect_uris. Establish where invalid resolved values are rejected. Review compatibility before replacing the current exception expectation. Use the RFC process for a significant public contract change.
3. Exercise the consumer through a strategy request with local statements and WebMock. Have the anchor set essential to true for an optional provider field and the intermediate set it to false. Vary only the presence of the field. Expect resolution to fail for the missing field and the valid control to redirect to the expected endpoint. Keep the merger real. Check the returned Rack result and external effects. Follow [spec conventions](../../spec/README.md).
4. Fix each confirmed discrepancy separately. Rerun the focused command in the baseline and the full suite with `bundle exec appraisal rails8 -- bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml`. Record distinct regressions caught, false alarms, runtime change and maintenance effort. A passing finite sweep covers only the enumerated domain.

## When to expand

Expand if an independent rule exposed a reproducible defect or settled a disputed expectation and the resulting test is easier to maintain than its examples. Stop when a rule duplicates existing coverage or depends on an undecided requirement.

- For [callback handling](../../lib/omniauth_openid_federation/strategy/callback_handling.rb), model one session as pending or consumed. Try two sequential callbacks after one request. A matched state consumed by the first callback should permit at most one code exchange in total. Observe the Rack results and count requests at the HTTP boundary. This says nothing about concurrent session writes. Compare with [existing examples](../../spec/omniauth_openid_federation/strategy/callback_phase_spec.rb) first.
- For [signed key publication](../../spec/omniauth_openid_federation/served_jwks_spec.rb), use a fixed clock. On a valid cache hit, require `0 <= max_age <= min(remaining_cache_seconds, exp - now)` in whole seconds. Reuse the existing rotation and expiry cases. Add exact boundary cases only if missing.

Defer a separate model checker until a concrete ordering question remains that short deterministic traces cannot answer. Keep cryptographic operations behind their existing library interfaces.

## Source

[Runciman, Naylor and Lindblad](https://citeseerx.ist.psu.edu/document?doi=2460c9b40ea3c4bbaef53c5f4ad2717154cf15b5&repid=rep1&type=pdf) describe exhaustive testing within a depth bound in Haskell. The pilot borrows the finite enumeration idea. [Ravi and Coblenz](https://cseweb.ucsd.edu/~mcoblenz/assets/pdf/OOPSLA_2025_PBT.pdf) observed more detected mutations per property test on average in their Python study. Their study leaves test authoring cost open. Neither study predicts a defect rate or time saving for this gem.
