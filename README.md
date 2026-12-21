# omniauth_openid_federation

[![Gem Version](https://badge.fury.io/rb/omniauth_openid_federation.svg?v=1.1.0)](https://badge.fury.io/rb/omniauth_openid_federation) [![Test Status](https://github.com/amkisko/omniauth_openid_federation.rb/actions/workflows/test.yml/badge.svg)](https://github.com/amkisko/omniauth_openid_federation.rb/actions/workflows/test.yml) [![codecov](https://codecov.io/gh/amkisko/omniauth_openid_federation.rb/graph/badge.svg?token=CX3O9M1GIT)](https://app.codecov.io/github/amkisko/omniauth_openid_federation.rb) [![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=amkisko_omniauth_openid_federation.rb&metric=alert_status)](https://sonarcloud.io/project/overview?id=amkisko_omniauth_openid_federation.rb)

OmniAuth strategy for OpenID Federation providers. Supports signed request objects, ID token encryption, and OpenID Federation 1.0 entity statements.

Design changes go through `rfcs/` (RFC 0001).

## Installation

Upgrading from 2.x? Review [relying party key migration](#rotating-relying-party-keys) and [provider key refresh](#refreshing-provider-keys) before deploying 3.0. The new cache store cannot read separate signing and encryption entries.

```ruby
# Gemfile
gem "omniauth_openid_federation"
```

For `require: false` (feature-flagged load), require the Rails entrypoint before routes:

```ruby
# Gemfile
gem "omniauth_openid_federation", require: false

# config/application.rb or an early initializer
require "omniauth_openid_federation/rails"
# Optional for API hosts without a HTML ApplicationController:
# OmniauthOpenidFederation.base_controller = "ActionController::API"
```

API hosts that must avoid Action Controller filters can mount Rack only:

```ruby
# config.ru or middleware
require "omniauth_openid_federation/rack"
map "/.well-known" do
  run OmniauthOpenidFederation::RackEndpoint.new
end
```

```bash
bundle install
```

## Features

- Signed request objects (RFC 9101): RS256 signing of authorization requests
- Optional request object encryption: RSA-OAEP when the provider requires it
- ID token encryption and decryption: RSA-OAEP and A128CBC-HS256
- OpenID Federation 1.0: entity statements and federation metadata
- Federation endpoint: publish entity statements at `/.well-known/openid-federation`
- Automatic key provisioning: extract or generate signing and encryption keys
- Separate signing and encryption keys when the host needs them
- Client assertion (`private_key_jwt`) for client authentication
- Input validation, rate limiting, and related request hardening

## Quick Start

### Step 1: Get Provider Information

Your provider will provide:
- **Entity statement URL**: `https://provider.example.com/.well-known/openid-federation`
- **Expected fingerprint hash**: For verification

Fetch and cache the entity statement:

```bash
rake openid_federation:fetch_entity_statement[
  "https://provider.example.com/.well-known/openid-federation",
  "expected-fingerprint-hash",
  "config/provider-entity-statement.jwt"
]
```

### Step 2: Generate Client Keys

```bash
rake openid_federation:prepare_client_keys
```

This generates:
- Private key: `config/client-private-key.pem` (keep secure, never commit)
- Public JWKS: `config/client-jwks.json` (send to provider for explicit registration)

**Security Warning**: 
- **NEVER commit production private keys to your repository**
- For production: Use environment variables (`OPENID_CLIENT_PRIVATE_KEY_BASE64`) or secure key management systems
- For development: Add private key files to `.gitignore`:
```
.federation*
*.pem
```

### Step 3: Register Client

**Explicit Registration** (default):
1. Send `config/client-jwks.json` to your provider
2. Receive Client ID from provider

**Automatic Registration** (if provider supports it):
- No pre-registration needed
- Set `client_entity_statement_url` to `https://your-app.com/.well-known/openid-federation`

### Step 4: Configure OmniAuth Strategy

```ruby
# config/initializers/devise.rb
require "omniauth_openid_federation"

# Global settings (optional)
OmniauthOpenidFederation.configure do |config|
  config.cache_ttl = 24 * 60 * 60
  config.rotate_on_errors = true
  config.http_timeout = 10
  config.max_retries = 3
end

if ENV["OPENID_ENABLED"] == "true"
  # Load private key from environment variable (recommended for production)
  private_key = if ENV["OPENID_CLIENT_PRIVATE_KEY_BASE64"]
    OpenSSL::PKey::RSA.new(Base64.decode64(ENV["OPENID_CLIENT_PRIVATE_KEY_BASE64"]))
  elsif ENV["OPENID_CLIENT_PRIVATE_KEY_PATH"]
    OpenSSL::PKey::RSA.new(File.read(Rails.root.join(ENV["OPENID_CLIENT_PRIVATE_KEY_PATH"])))
  else
    OpenSSL::PKey::RSA.new(File.read(Rails.root.join("config", "client-private-key.pem")))
  end

  entity_statement_path = ENV["OPENID_ENTITY_STATEMENT_PATH"] || 
    Rails.root.join("config", ".federation-entity-statement.jwt").to_s

  # Configure CSRF protection and host binding (OmniAuth 2.2+)
  if defined?(OmniAuth)
    OmniAuth.config.allowed_request_methods = [:post]
    # Reject forged Host / X-Forwarded-Host on callback URL construction (CVE-2026-63183).
    # Prefer an explicit full_host string or proc when the public origin is fixed.
    OmniAuth.config.allowed_hosts = [ENV.fetch("APP_HOST", "localhost")]
    OmniAuth.config.request_validation_phase = lambda do |env|
      request = Rack::Request.new(env)
      return true if request.path.end_with?("/callback")
      
      session = env["rack.session"] || {}
      token = request.params["authenticity_token"] || request.get_header("X-CSRF-Token")
      expected_token = session[:_csrf_token] || session["_csrf_token"]
      
      if token.present? && expected_token.present?
        ActiveSupport::SecurityUtils.secure_compare(token.to_s, expected_token.to_s)
      else
        false
      end
    end
  end

  Devise.setup do |config|
    config.omniauth :openid_federation,
      strategy_class: OmniAuth::Strategies::OpenIDFederation,
      name: :openid_federation,
      scope: [:openid],
      response_type: "code",
      discovery: true,
      client_auth_method: :jwt_bearer,
      client_signing_alg: :RS256,
      entity_statement_path: entity_statement_path,
      always_encrypt_request_object: true,
      client_options: {
        identifier: ENV["OPENID_CLIENT_ID"],
        redirect_uri: ENV["OPENID_REDIRECT_URI"] || "#{ENV["APP_URL"]}/users/auth/openid_federation/callback",
        private_key: private_key
      }
  end
end
```

### Step 5: Configure Federation Endpoint (For Automatic Registration)

```ruby
# config/initializers/omniauth_openid_federation.rb
if ENV["OPENID_ENABLED"] == "true"
  app_url = ENV["APP_URL"] || "https://your-app.example.com"
  
  private_key = if ENV["OPENID_CLIENT_PRIVATE_KEY_BASE64"]
    OpenSSL::PKey::RSA.new(Base64.decode64(ENV["OPENID_CLIENT_PRIVATE_KEY_BASE64"]))
  elsif ENV["OPENID_CLIENT_PRIVATE_KEY_PATH"]
    OpenSSL::PKey::RSA.new(File.read(Rails.root.join(ENV["OPENID_CLIENT_PRIVATE_KEY_PATH"])))
  else
    OpenSSL::PKey::RSA.new(File.read(Rails.root.join("config", "client-private-key.pem")))
  end

  client_entity_statement_path = ENV["OPENID_CLIENT_ENTITY_STATEMENT_PATH"] || 
    Rails.root.join("config", "client-entity-statement.jwt").to_s

  OmniauthOpenidFederation::FederationEndpoint.auto_configure(
    issuer: app_url,
    private_key: private_key,
    entity_statement_path: client_entity_statement_path,
    metadata: {
      openid_relying_party: {
        redirect_uris: [
          ENV["OPENID_REDIRECT_URI"] || "#{app_url}/users/auth/openid_federation/callback"
        ],
        client_registration_types: ["automatic"],
        application_type: "web",
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "RS256",
        request_object_signing_alg: "RS256",
        id_token_encrypted_response_alg: "RSA-OAEP",
        id_token_encrypted_response_enc: "A128CBC-HS256",
        organization_name: ENV["OPENID_ORGANIZATION_NAME"]
      }
    }
  )
end
```

### Step 6: Add Routes

Well-known paths must sit at site root (`/.well-known/...`). Put one of these inside a single `Rails.application.routes.draw` block. A nested second `routes.draw` clears earlier routes in that file, including an Engine mount.

```ruby
# config/routes.rb
Rails.application.routes.draw do
  if ENV["OPENID_ENABLED"] == "true"
    # Option A: mount Engine at site root
    mount OmniauthOpenidFederation::Engine => "/"

    # Option B (API / feature-flag hosts): draw the same controller actions on the host
    # OmniauthOpenidFederation.draw_well_known_routes(self)
  end

  devise_for :users, controllers: {
    omniauth_callbacks: "users/omniauth_callbacks"
  }
end
```

For hosts that must stay outside Action Controller filters, use Rack instead of the Engine (see Installation).

### Step 7: Create Callback Controller

```ruby
# app/controllers/users/omniauth_callbacks_controller.rb
class Users::OmniauthCallbacksController < Devise::OmniauthCallbacksController
  skip_before_action :verify_authenticity_token, only: [:openid_federation, :failure]
  skip_before_action :authenticate_user!, only: [:openid_federation, :failure]

  def openid_federation
    auth = request.env["omniauth.auth"]
    # auth.extra.raw_info is ID token claims merged with UserInfo (iss/sub/aud/exp/iat stay from the ID token).
    # auth.extra.id_token_claims is the verified ID token payload only (use this for acr and other signed claims).
    user = User.find_or_create_from_omniauth(auth)
    
    if user&.persisted?
      sign_in_and_redirect user, event: :authentication
    else
      redirect_to root_path, alert: "Authentication failed"
    end
  end

  def failure
    redirect_to root_path, alert: "Authentication failed"
  end
end
```

### Step 8: Create User Model Method

```ruby
# app/models/user.rb
class User < ApplicationRecord
  def self.find_or_create_from_omniauth(auth)
    user = find_by(provider: auth.provider, uid: auth.uid)
    
    if user
      user.update(
        email: auth.info.email,
        name: auth.info.name
      )
    else
      user = create(
        provider: auth.provider,
        uid: auth.uid,
        email: auth.info.email,
        name: auth.info.name
      )
    end
    
    user
  end
end
```

## Passing Custom Parameters

### Using `request_object_params` (Allow-List)

Pass custom parameters via `request_object_params` allow-list:

```ruby
config.omniauth :openid_federation,
  request_object_params: ["custom_param", "another_param"],
  # ... other options
```

Parameters in the allow-list are automatically included in the JWT request object if present in the HTTP request.

### Using `prepare_request_object_params` (Proc)

Use `prepare_request_object_params` proc to modify parameters before they're added to the signed request object. This is useful for:
- Combining config values with form values (e.g., base `acr_values` + provider-specific)
- Adding config-based parameters (e.g., `ftn_spname` from config)
- Transforming or validating parameters

```ruby
config.omniauth :openid_federation,
  request_object_params: [:ftn_spname], # Allow-list for provider-specific params (example claim name)
  default_request_object_claims: {
    ui_locales: "fi",
    acr_values: ENV["OPENID_ACR_VALUES"]
  },
  required_request_object_claims: %w[ftn_spname acr_values ui_locales],
  allowed_acr_values: [ENV["OPENID_ACR_VALUES"]].compact,
  require_entity_statement_fingerprint: true,
  prepare_request_object_params: proc do |params|
    # Combine config acr_values with form acr_values
    form_acr_values = params["acr_values"]&.to_s&.strip
    config_acr_values = ENV["OPENID_ACR_VALUES"].to_s.strip
    
    if config_acr_values.present? && form_acr_values.present?
      params["acr_values"] = "#{config_acr_values} #{form_acr_values}".strip
    elsif config_acr_values.present?
      params["acr_values"] = config_acr_values
    end
    
    # Add custom parameter from config
    params["ftn_spname"] = ENV["OPENID_FTN_SPNAME"] if ENV["OPENID_FTN_SPNAME"].present?
    
    params
  end,
  # ... other options
```

**Form Example** (pass clean values, proc handles combining):

```ruby
# In your form - pass only provider-specific value
<%= button_to "Login", user_openid_federation_omniauth_authorize_path, 
    method: :post,
    params: { acr_values: "provider_specific_level" } %>
```

The proc will combine this with config values before adding to the signed JWT.

## Rodauth Integration

This strategy can be used with the Rodauth authentication framework via the
[`rodauth-omniauth` feature](https://github.com/janko/rodauth-omniauth).

### Minimal Roda/Rodauth setup

```ruby
require "roda"
require "rodauth"
require "rodauth/omniauth"
require "omniauth_openid_federation"

DB = Sequel.sqlite # or your production database

DB.create_table? :accounts do
  primary_key :id
  String :email, null: false
end

DB.create_table? :account_identities do
  primary_key :id
  foreign_key :account_id, :accounts, null: false
  String :provider, null: false
  String :uid, null: false
  index [:provider, :uid], unique: true
end

class App < Roda
  plugin :sessions, secret: ENV.fetch("SESSION_SECRET") { SecureRandom.hex(32) }
  plugin :json

  plugin :rodauth, json: true do
    db DB
    enable :omniauth

    # Mount OmniAuth under /auth, as recommended by rodauth-omniauth
    omniauth_prefix "/auth"

    omniauth_provider :openid_federation,
      nil,
      nil,
      strategy_class: OmniAuth::Strategies::OpenIDFederation,
      name: :openid_federation,
      issuer: ENV.fetch("OPENID_ISSUER", "https://provider.example.com"),
      audience: ENV.fetch("OPENID_AUDIENCE", "https://provider.example.com"),
      client_options: {
        identifier: ENV["OPENID_CLIENT_ID"],
        redirect_uri: ENV["OPENID_REDIRECT_URI"] || "https://your-app.example.com/auth/openid_federation/callback",
        host: URI.parse(ENV.fetch("OPENID_ISSUER", "https://provider.example.com")).host,
        scheme: URI.parse(ENV.fetch("OPENID_ISSUER", "https://provider.example.com")).scheme,
        authorization_endpoint: "/oauth2/authorize",
        token_endpoint: "/oauth2/token",
        userinfo_endpoint: "/oauth2/userinfo",
        jwks_uri: "/.well-known/jwks.json",
        private_key: OpenSSL::PKey::RSA.new(
          Base64.decode64(ENV.fetch("OPENID_CLIENT_PRIVATE_KEY_BASE64"))
        )
      },
      entity_statement_url: ENV["OPENID_ENTITY_STATEMENT_URL"],
      entity_statement_fingerprint: ENV["OPENID_ENTITY_STATEMENT_FINGERPRINT"]
  end

  route do |r|
    # Rodauth authentication + OmniAuth endpoints
    # r.rodauth automatically handles omniauth routes based on omniauth_prefix setting
    r.rodauth

    r.root do
      if rodauth.logged_in?
        {logged_in: true, account_id: rodauth.session_value}
      else
        {logged_in: false}
      end
    end
  end
end
```

With this configuration, the Rodauth `:omniauth` feature:

- uses `OmniAuth::Strategies::OpenIDFederation` as the strategy implementation,
- calls the strategy's request and callback phases under `/auth/openid_federation`,
- persists external identities into the `account_identities` table following the
  [`rodauth-omniauth` schema](https://github.com/janko/rodauth-omniauth),
- and exposes helper methods like `rodauth.omniauth_auth`, `rodauth.omniauth_email`,
  and `rodauth.omniauth_name` as documented in the
  [Rodauth documentation](https://rodauth.jeremyevans.net/documentation.html)
  and [`rodauth-omniauth` README](https://github.com/janko/rodauth-omniauth).

## Rake Tasks

### Prepare Client Keys

```bash
rake openid_federation:prepare_client_keys
```

### Fetch Entity Statement

```bash
rake openid_federation:fetch_entity_statement[
  "https://provider.example.com/.well-known/openid-federation",
  "expected-fingerprint-hash",
  "config/provider-entity-statement.jwt"
]
```

### Test Authentication Flow

```bash
rake openid_federation:test_authentication_flow[
  "https://provider.example.com/login",
  "https://your-app.com",
  "urn:mace:incommon:iap:silver"
]
```

## Configuration Options

### Required

- `client_options.identifier` - Client ID from provider
- `client_options.redirect_uri` - Callback URL
- `client_options.private_key` or `signing_key` - RSA private key for signing (OpenSSL key, PEM string, or callable resolved on each use)
- `entity_statement_path` - Path to cached entity statement file

### Optional

- `signing_key` / `client_options.signing_key` - RP signing key (preferred over a shared `private_key`)
- `encryption_key` / `client_options.encryption_key` - RP decryption key for encrypted ID tokens / userinfo
- `signing_key_source` / `decryption_key_source` - `:local` or `:federation` (federation JWKS must include private `d` to sign or decrypt locally)
- `entity_statement_url` - URL to fetch entity statement (auto-fetches if provided)
- `entity_statement_fingerprint` - Fingerprint for verification
- `client_entity_statement_url` - Client entity statement URL (for automatic registration)
- `client_entity_statement_path` - Client entity statement path (cached copy)
- `always_encrypt_request_object` - Force encryption of request objects (default: false)
- `request_object_params` - Array of parameter names to include in request object (allow-list)
- `prepare_request_object_params` - Proc to modify params before adding to signed request object: `proc { |params| modified_params }`
- `default_request_object_claims` - Hash of default claims merged before `prepare_request_object_params` (request params override defaults)
- `required_request_object_claims` - Array of claim names that must be present in the signed request object (raises before redirect)
- `allowed_acr_values` - When set, ID token `acr` must match one of the configured values
- `require_entity_statement_fingerprint` - When true, fetching provider entity statements from URL or issuer requires `entity_statement_fingerprint`
- `discovery` - Enable automatic endpoint discovery (default: true)

## Refreshing provider keys

When the provider advertises `signed_jwks_uri`, `rotate_jwks` reports a failed signed refresh to the caller. Handle the failure in the refresh job. The gem no longer retries that request against the unsigned endpoint. A signed key set expires at the earliest of its signed expiry and the writer's and reader's local TTLs. Setting `cache_ttl` to `nil` removes only the local limit.

When provider key requests overlap, only the most recently registered refresh can supply keys for subsequent lookups. Each caller still receives its own validated response. Registration order describes requests at the cache. It does not establish which keys the provider published most recently. A failed newest request leaves a cache miss. Manual deletion through `Cache.delete_jwks` or `Cache.delete_signed_jwks` also invalidates pending responses. Reuse the same verification keys when deleting a scoped entry.

Use a cache with coherent reads and atomic single-item writes across participating workers. The default protocol keeps one registration and one result per slot. When the two values disagree, the reader checks the pair once more. A persistent mismatch costs another fetch. A custom adapter can avoid that miss by implementing the [atomic conditional write contract](rfcs/0007-provider-key-refresh.md#overlapping-refreshes). All workers should use the same protocol. Change the cache namespace when migrating a shared cache with older workers. A custom `cache_key` is an opaque slot. Read provider keys through the fetchers.

When the Rails adapter wraps a local ActiveSupport FileStore directly, workers coordinate through the cache directory. Use a private, stable directory on a filesystem that supports directory locks. Readers can run together. Updates for different providers sharing that directory take turns during the cache operations. The lock is released before provider requests. Concurrent misses can still start separate requests. If directory locking is unavailable, the adapter falls back to the two-slot checks. Avoid clearing the store or replacing its directory during refreshes.

## Rotating relying party keys

Use one `record = store.load` for both roles in a request. Separate calls can observe different rotations. The [rotation example](examples/relying_party_key_rotation.rb.example) shows how to use the same record for the published keys.

`RelyingPartyKeyStore::FileStore` coordinates readers and writers through a lock on the signing directory. Give each pair stable paths in a trusted, private local directory that supports locking and rename. Stop legacy writers and readers before switching. Keep the hidden recovery files in place after an interruption. The next store operation can finish recovery and may need write access. Direct PEM reads bypass this protection. Recovery covers process exit and ordinary write failures. It does not guarantee persistence across power loss.

`RelyingPartyKeyStore::CacheStore` now requires atomic replacement of a single array containing both transformed values. The default transform stores plaintext. Use a protected backend or supply `encrypt:` and `decrypt:` for shared caches.

When upgrading from split cache entries, pause rotations, load the current pair from your authoritative key store and call `store.store(signing_key: signing_key, encryption_key: encryption_key)` under a fresh prefix. Verify both public keys with one `store.load` before switching readers. Retire the old entries after old processes stop. The new reader ignores split entries. Restore an evicted pair from the same authoritative source. After a lost write response, reload and compare the pair before retrying.

## Security

- All user input is validated and sanitized
- Configuration values are trusted (not validated)
- Signed request objects are required (RFC 9101)
- CSRF protection via Rails tokens (request phase) and OAuth state (callback phase)
- Private keys should never be committed to version control

## Troubleshooting

**"Missing authorization code"**: Check that redirect_uri matches provider configuration exactly.

**"Failed to exchange authorization code"**: Verify private key is correct and client_id matches provider.

**"Entity statement not found"**: Ensure entity statement is fetched and cached locally, or provide `entity_statement_url`.

## Requirements

- Ruby >= 3.4 (security patch floor: 3.4.13+ or 4.0.10+; see ruby-lang.org Regexp/String advisories from 2026-10-23 and 2026-11-18)
- Rails >= 7.2 (or compatible Rack application; see Appraisal gemfiles)
- OpenSSL (for RSA key operations)

## Example Files

Examples live in the GitHub repository `examples/` tree (not shipped inside the gem package):
- `examples/standalone_multiple_endpoints_example.rb` - Standalone Sinatra app with multiple auth endpoints and entrance point-based redirects
- `examples/config/initializers/devise.rb.example` - Devise integration example (Rails)
- `examples/config/initializers/omniauth_openid_federation.rb.example` - Federation endpoint configuration
- `examples/config/open_id_connect_config.rb.example` - Configuration class example

## Development

```bash
git clone https://github.com/amkisko/omniauth_openid_federation.rb.git
cd omniauth_openid_federation.rb
bundle install
bundle exec polyrun parallel-rspec --workers 5 -c polyrun.yml
```

Same flow as CI; optional wrappers [`bin/rspec_parallel`](bin/rspec_parallel) and [`bin/appraisals`](bin/appraisals) (runs **`polyrun parallel-rspec`** per Appraisal gemfile). Details: **[spec/README.md](spec/README.md)** and **`polyrun.yml`**.

## Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## References

### Specifications

- [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html)
- [RFC 9101: OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9101.html)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)

### Related Gems

- [omniauth](https://github.com/omniauth/omniauth) - Authentication framework
- [devise](https://github.com/heartcombo/devise) - Rails authentication solution
- [jwt](https://github.com/jwt/ruby-jwt) - JSON Web Token implementation
- [jwe](https://rubygems.org/gems/jwe) - JSON Web Encryption (via `OmniauthOpenidFederation::Jwe`)
- [oauth2](https://github.com/oauth-xx/oauth2) - OAuth 2.0 client (via `OmniauthOpenidFederation::OidcClient`)
- [http](https://github.com/httprb/http) - HTTP client
- [anyway_config](https://github.com/palkan/anyway_config) - Configuration management
- [action_reporter](https://github.com/basecamp/action_reporter) - Error reporting

## Links

- [GitHub](https://github.com/amkisko/omniauth_openid_federation.rb)
- [GitLab](https://gitlab.com/amkisko/omniauth_openid_federation.rb)
- [RubyGems](https://rubygems.org/gems/omniauth_openid_federation)
- [Versions Atom](https://rubygems.org/gems/omniauth_openid_federation/versions.atom) (feed id `10007301350098`)
- [libraries.io](https://libraries.io/rubygems/omniauth_openid_federation)
- [Deps.dev](https://deps.dev/rubygems/omniauth_openid_federation)
- [SonarCloud](https://sonarcloud.io/project/overview?id=amkisko_omniauth_openid_federation.rb)
- [Snyk](https://snyk.io/test/github/amkisko/omniauth_openid_federation.rb)
- [Codecov](https://app.codecov.io/github/amkisko/omniauth_openid_federation.rb)
- [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/amkisko/omniauth_openid_federation.rb)

## License

MIT License. See [LICENSE.md](LICENSE.md) for details.

## Sponsors

Sponsored by [Kisko Labs](https://www.kiskolabs.com).

<a href="https://www.kiskolabs.com">
  <img src="kisko.svg" width="200" alt="Sponsored by Kisko Labs" />
</a>
