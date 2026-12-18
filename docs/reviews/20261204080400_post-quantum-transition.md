# Post-quantum readiness: federation signatures and JWE

## Participants

- Andrei Makarov (@amkisko)

## Decisions

The 2026-12-04 review covered signing, verification, RSA key handling, and JWE. Keep the current wire formats until supported peers can verify or decrypt their replacements.

## Effects

- Signature integrity (source). The authorization request and client assertion writers use `RS256` regardless of `client_signing_alg`. Federation entity statement writers also use `RS256`. The trust-chain verifier allows `RS256`, `PS256`, `ES256`, `ES384`, and `ES512`; the ID-token verification path checked here requires `RS256`. These are classical signatures.
- JWE confidentiality (source). When the relying party encrypts a request object, it requires `RSA-OAEP` for key management and takes the content encryption algorithm from provider metadata. For inbound encrypted ID tokens and UserInfo, it passes the resolved RSA private key to `jwe`. This path has no post-quantum recipient. The lifetime of the underlying claims, rather than token expiry, determines how long captured ciphertext remains sensitive.
- Transport (partial). The federation HTTP client configures peer verification. Token exchange and UserInfo can use a separate client. The review did not observe production TLS groups or enforcement, and did not inventory deployed issuer profiles, key custody, or retained copies. Hybrid TLS would leave the JWS and JWE formats unchanged.

## Next

1. Relying-party and issuer operators: inventory signers, verifier versions, trust-anchor owners, key custody and recovery, rollover limits, and retention. Prioritize signing by the last verifier that must work and encryption by the data's exposure and lifetime.
2. The maintainer and federation operators: agree on JWS/JWK and JWE recipient profiles per path. Confirm support in the resolved JOSE dependencies and deployed peers. Define the allowed algorithms per role and issuer; reject unapproved algorithms without silent fallback.
3. Before enabling new writers, stage readers, trust anchors, and recovery keys. Test old and new artifacts during rollover. Test rejection of wrong issuers, keys, types, and algorithms, and rejection of obsolete roots after cutover. If policy requires both parts of a hybrid signature, the verifier must reject the signature when either part is missing or invalid. Verify JWKS rollover, gateway size limits, and recovery of retained artifacts. Record exceptions and expiry. Earlier captures still depend on the original key-management scheme.

## Source

- Writers: [`jws.rb`](../../lib/omniauth_openid_federation/jws.rb), [`oidc_client.rb`](../../lib/omniauth_openid_federation/oidc_client.rb), and [`entity_statement_builder.rb`](../../lib/omniauth_openid_federation/federation/entity_statement_builder.rb).
- Verifiers: [`trust_chain_signature.rb`](../../lib/omniauth_openid_federation/federation/trust_chain_signature.rb), [`entity_statement_validator.rb`](../../lib/omniauth_openid_federation/federation/entity_statement_validator.rb), and [`id_token_decoding.rb`](../../lib/omniauth_openid_federation/strategy/id_token_decoding.rb).
- Encryption and transport: [`key_resolver.rb`](../../lib/omniauth_openid_federation/key_resolver.rb), [`jwe.rb`](../../lib/omniauth_openid_federation/jwe.rb), and [`http_client.rb`](../../lib/omniauth_openid_federation/http_client.rb).
