# CHANGELOG

## 3.0.0 (2026-12-21)

### Breaking changes

- Store both relying party keys in one atomic `CacheStore` entry. Version 3 cannot read the separate entries written by 2.x
- Reject distinct signing and encryption keys at the same `FileStore` path. When both roles share a path, `rotate` generates one key for both
- Propagate signed JWKS refresh failures from `rotate_jwks` instead of falling back to the unsigned endpoint

### Security fixes

- Require `oauth2` >= 2.1.0, `jwt` >= 3.3.1 and `omniauth` >= 2.4.3 within their current major versions
- Block token exchange redirects that change the scheme, host or port
- Reject ID tokens with a non-numeric `nbf` claim
- Isolate cached provider keys by URI, fetch mode and verification keys
- Stop reusing signed provider keys at expiry even when `cache_ttl` is unset

### Migration notes

- If you use `CacheStore`, pause rotations and [restore the current pair under a fresh prefix](https://github.com/amkisko/omniauth_openid_federation.rb/blob/3.0.0/README.md#rotating-relying-party-keys). Verify both keys with one `load` before switching readers
- If you use `FileStore`, stop 2.x readers and writers before switching. Use separate paths for distinct keys
- If your token endpoint redirects to another origin, configure the final URL directly
- If the provider advertises `signed_jwks_uri`, handle refresh failures in the job that calls `rotate_jwks`
- If 2.x and 3.x workers share a provider cache, [choose a fresh custom `cache_key`](https://github.com/amkisko/omniauth_openid_federation.rb/blob/3.0.0/README.md#refreshing-provider-keys) for 3.x. Default keys change automatically
- When invalidating a JWKS entry fetched with verification keys, pass the same keys as `entity_jwks:` to `Cache.delete_jwks`. This already applies to `Cache.delete_signed_jwks`

### Bug fixes

- Send `client_id` in the token request form when exchanging an authorization code with `private_key_jwt`
- Raise `ConfigurationError` when `CacheStore` cannot confirm a key pair write
- Recover interrupted signing and encryption key updates on the next local file store operation
- Prevent late responses from restoring deleted provider keys or superseding a newer refresh
- Coordinate provider key updates across Rails workers sharing a local file cache with directory locking
- Try another authority hint when a trust path ends in a cycle or exceeds the configured length
- Apply the immediate superior's metadata before checking all required provider fields, including those outside the endpoint list
- Preserve requirements from every authority, filter lists to permitted values and reject conflicting policies or unsupported critical operators
- Return an empty list for disjoint `subset_of` constraints. Continue to reject disjoint `one_of` constraints

## 2.4.0 (2026-12-18)

- Generate signed JWKS cache keys in standalone Ruby without loading ActiveSupport
- Reject malformed ID token subjects, audiences and timestamps. Require the UserInfo subject to match the ID token as a string
- Refuse to publish private or symmetric key fields in federation key sets
- Refresh stale key sets after rotation and limit HTTP cache lifetimes for short-lived statements and signed key sets
- Return lowercase response header names from the Rack endpoint for Rack 3 compatibility
- Document host Ruby security patch floor 3.4.13+ or 4.0.10+ for Regexp and String case-conversion fixes; local toolchain pin is 4.0.10
- Require OmniAuth `>= 2.3.1` and omniauth-oauth2 `>= 1.10.1` (host-header binding / CVE-2026-63183); document `OmniAuth.config.allowed_hosts` or `full_host` in README and Devise example
- Refresh lockfiles for rack 3.2.8, addressable 2.9.2, activesupport security patches, rodauth `>= 2.50.0`, and sqlite3 2.10.2

## 2.3.0 (2026-11-18)

- Expose verified ID token claims on `auth.extra.id_token_claims` (including `acr` and other signed claims) separately from the UserInfo-merged `raw_info`
- Stop shipping `examples/` inside the gem package; use the repository tree for examples
- Load rake/CLI helpers via `require "omniauth_openid_federation/tasks"` instead of the main gem entry

## 2.2.1 (2026-11-11)

- Fix README Rails routes example: keep Engine mount inside one `routes.draw` (a nested second draw cleared the mount and 404'd well-known paths)
- Add `OmniauthOpenidFederation.draw_well_known_routes` for host-drawn well-known paths; share route definitions with the Engine
- Add optional `encrypt` / `decrypt` callables on `RelyingPartyKeyStore::CacheStore` (default remains plaintext PEM through the cache adapter)

## 2.2.0 (2026-11-11)

- Fix Rack well-known entity configuration responses to use `application/entity-statement+jwt`
- Add `require "omniauth_openid_federation/rails"` for `require: false` hosts, injectable federation controller base, and signed JWKS `.jwt` / `.jose` path aliases
- Add reloadable relying-party signing and encryption keys (callables), `reset_client!`, and optional file / ENV / cache key stores
- Stop depending on ActiveSupport `Hash#stringify_keys` when normalizing JWKS

## 2.1.0 (2026-10-29)

- BREAKING: Require Ruby `>= 3.4` (gemspec); drop Rails 6 and TruffleRuby appraisal targets from the tested matrix
- Fix trust chain resolution to bind fetched entity configurations to the requested entity id and verify trust-anchor statements with pinned `trust_anchors[].jwks`
- Fix `EntityStatementValidator` authority_hints checks to use the subject entity configuration (`subject_entity_configuration:`)
- Fix UserInfo merge so `sub` must match the ID token and identity claims (`iss`, `sub`, `aud`, `exp`, `iat`) stay from the ID token
- Fix signed JWKS handling to fail closed on signature, validation, and fetch errors instead of falling back to unsigned `jwks_uri`
- Fix signed JWKS cache keys to include the verifying `entity_jwks` digest
- Fix OAuth callback to validate `state` before handling authorization `error` responses
- Fix configured `entity_statement_path` missing-file handling to raise `ConfigurationError` instead of silent network fallback
- Fix endpoint resolution so configured entity-statement files under `Dir.tmpdir` are not deleted after resolve
- Fix `client_entity_statement_url` so `load_client_entity_statement` fetches from the URL
- Fix `Utils.validate_file_path!` allowed-directory checks to require a path-separator boundary
- Stop streaming HTTP responses at the configured byte limit and close oversized responses before buffering the remaining body
- Add `rfcs/` starter pack: process (RFC 0001), positioning (RFC 0002), and Standards Track design RFCs 0003-0006 for strategy, trust chain, token verification, and federation endpoint
- Document Ruby `>= 3.4` in README requirements

## 2.0.0 (2026-07-06)

- BREAKING: Replace `openid_connect` and `json-jwt` with `OmniauthOpenidFederation::OidcClient`, `AccessToken`, and `IdToken` built on `oauth2` and `jwt`
- BREAKING: Drop explicit `rack` runtime dependency; load Rack federation endpoints via `require "omniauth_openid_federation/rack"`
- BREAKING: Validate ID token `iss`, `aud`, and session `nonce` in `callback_phase`
- BREAKING: Fail closed on trust chain resolution errors instead of returning empty metadata
- BREAKING: Reject `alg: none` in access token JWT handling
- BREAKING: Remove broad JWKS decode retry on non-signature errors
- BREAKING: Reject unknown `crit` claims in entity statement validation
- BREAKING: Enforce minimum RSA key size (2048 bits) in `Validators.validate_private_key!`
- Use `jwe` gem for JWE encrypt/decrypt instead of `json-jwt`
- Refactor `OmniAuth::Strategies::OpenIDFederation` into concern modules under `lib/omniauth_openid_federation/strategy/`
- Add `OmniauthOpenidFederation::SecureCompare` for constant-time string comparison in the strategy
- Add `OmniauthOpenidFederation::JwtResponseDecoder` for encrypted/signed JWT userinfo and resource responses
- Add behavioral contract specs for token exchange, userinfo, and JWE parity with former `openid_connect` flow
- Add Telia Tunnistus PP entity statement fixture and contract spec (A128GCM and A128CBC-HS256)
- Add provider-agnostic strategy options: `default_request_object_claims`, `required_request_object_claims`, `allowed_acr_values`, `require_entity_statement_fingerprint`
- Use `Jwe.encrypted?` for JWE detection in `AccessToken#resource_request` and `TasksHelper`
- Deduplicate entity statement loading in `access_token.rb` via `load_entity_statement_content`
- Verify subordinate entity statement signatures in trust chain resolution
- Wire `verify_ssl` into `HttpClient` SSL options
- Use `CacheAdapter` in `RateLimiter` instead of `Rails.cache` directly
- Use issuer-scoped cache keys for federation JWKS and signed JWKS endpoints
- Fix OAuth callback failures in `callback_phase` to return the Rack response from `fail!` instead of `nil`; avoids `Rack::ETag` `NoMethodError` and HTTP 500 on auth failure
- Fix flaky `test_local_endpoint` spec when `SSL_CERT_FILE` is set in the environment
- Replace internal `decode_id_token` stubs in strategy specs with JWKS-backed setup
- Add `HttpClient.post` with form data, headers, and connect/read timeouts
- Retry GET requests on HTTP 429, 502, and 503; POST requests default to no retry
- Auto-configure SSL CA file when peer verification is enabled
- Route rake task HTTP through `HttpClient` instead of ad hoc `Net::HTTP`

## 1.3.2 (2025-12-09)

- Added `TimeHelpers` module for compatibility with non-Rails environments
- Replaced `Time.zone` usage with `TimeHelpers` to work with or without ActiveSupport

## 1.3.1 (2025-12-09)

- Enhanced SSL configuration for HTTPS requests in tasks_helper.rb
- Updated federation controller to use ApplicationController
- Updated routes to have semaphore if it is already loaded
- Updated gemfiles and workflows for Rails 8 compatibility
- Improved time handling in integration and mock server classes using Time.zone.now

## 1.3.0 (2025-11-28)

- Added `prepare_request_object_params` proc option to customize request parameters before signing
- Enhanced security validation for all user-provided parameters
- Improved `acr_values` handling per OpenID Connect Core 1.0 specification

## 1.2.2 (2025-11-27)

- Fix gemfile to include app and config directories

## 1.2.1 (2025-11-27)

- Clean up Railtie loading patches to fully rely on Zeitwerk and autoloading

## 1.2.0 (2025-11-27)

- Created `OmniauthOpenidFederation::Engine` class inheriting from `Rails::Engine`
- Engine provides controllers via standard Rails autoloading mechanisms
- Routes are now defined in Engine's `config/routes.rb` file
- Routes must now be mounted using `mount OmniauthOpenidFederation::Engine => "/"` in `config/routes.rb`
- `FederationEndpoint.mount_routes` is still available for backward compatibility

## 1.1.0 (2025-11-26)

- Enhanced instrumentation: All blocking exceptions automatically reported through instrumentation system, including OmniAuth middleware errors (like AuthenticityTokenProtection)
- CSRF protection instrumentation: New authenticity_error event type for reporting OmniAuth CSRF failures
- Comprehensive error reporting: Override fail! method in strategy to catch and instrument all authentication failures
- CSRF protection documentation: Added Step 7 in README for request and callback CSRF configuration
- CSRF configuration examples: Added complete examples in examples/config/initializers/devise.rb.example and examples/app/controllers/users/omniauth_callbacks_controller.rb.example
- Deprecation warnings: Added runtime deprecation warnings for json_jwt method and ftn_spname option to guide users to recommended alternatives
- Code cleanup: Removed deprecated load_signing_key method (unused, returned nil)
- Updated deprecation notices: Fixed deprecation notices to reference correct replacement methods (request_object_params instead of non-existent provider_extension_params)
- Renamed option: `allow_authorize_params` -> `request_object_params` for clarity (uses RFC 9101 terminology, clearly indicates params go into JWT request object)

## 1.0.0 (2025-11-26)

- Initial public release
- OpenID Federation 1.0 entity statement validation and trust chain resolution
- Signed authorization requests
- ID token encryption and decryption
- Client authentication without shared secrets (`private_key_jwt`)
- Provider key rotation handling
- Rate limiting, path traversal protection, and error sanitization
- Thread-safe configuration and bounded retry delays
- Works with OpenID Federation providers that accept custom extension parameters
- Compatible with Rails, Sinatra, Rack, and other Rack-compatible frameworks
- Rake tasks for entity statements and key management
- RBS type signatures for IDE support
