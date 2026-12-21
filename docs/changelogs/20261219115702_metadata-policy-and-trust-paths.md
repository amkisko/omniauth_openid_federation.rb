# Metadata policy and trust paths

## Participants

Andrei Makarov (@amkisko)

## Decisions

Apply the existing [RFC 0004](../../rfcs/0004-trust-chain-and-entity-statements.md) contract to complete provider metadata. Keep hint order and the configured maximum number of statements. Preserve the caller's string or symbol keys.

## Effects

Combine allowed lists by intersection and required lists by union. Keep an essential field mandatory if any authority requires it. Distinguish an empty allowed list from a missing rule. A disjoint subset_of now produces an empty list. Consumers must still check field-specific requirements. A disjoint one_of remains an error.

Apply the immediate superior's metadata to existing entity types before checking the full provider metadata. Reject inconsistent combinations, malformed operands and unsupported critical operators. Only cache completed policy merges.

Start each resolution with a fresh traversal. Continue after a cycle or dead end and reconsider a shared authority when a shorter path leaves enough room to reach the trust anchor. Reuse an edge validation only for the same issuer and subject within that traversal.

## Source

- [Regression cases, pressure runs and limits](../issues/20261219115702_federation-contract-pressure.md)
- [Trust path and provider metadata cases](../../spec/omniauth_openid_federation/strategy/trust_chain_policy_spec.rb)
- [OpenID Federation 1.0, policy enforcement](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.4)
