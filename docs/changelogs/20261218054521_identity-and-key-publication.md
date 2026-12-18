# Identity claims and federation key publication

## Participants

Andrei Makarov (@amkisko)

## Decisions

Keep the existing authentication flow and cache keys. Require a string subject at both identity boundaries. Treat the configured public keys and signer as authoritative even when a cache entry exists.

## Effects

- Reject invalid ID token subjects, non-string audience members and non-numeric issue or expiry times. A numeric UserInfo subject can no longer match a string by conversion.
- Reject private JWK fields in the key lists before signing or serving them. Hosts that pass private JWK exports to publication methods must provide public exports.
- Share the JWKS responses between Rack and Rails. Validate cached signatures and refresh stale data on rotation. Limit the HTTP cache lifetime by the configured lifetime and the remaining validity of cached signed key sets.
- Return lowercase Rack header names. Applications reading the raw header hash should use lowercase keys.
- Include project signatures in the lint and release checks. Resolve external names with local declarations for validation only.

## Source

- Release target: `2.4.0`
- [Regression evidence and measurements](../issues/20261218052636_identity-and-key-publication-pressure.md)
