require "spec_helper"
require "omniauth_openid_federation/rack_endpoint"

RSpec.describe OmniauthOpenidFederation::RackEndpoint do
  let(:federation) { OmniauthOpenidFederation::FederationEndpoint }
  let(:config) { federation.configuration }
  let(:clock) { Time.utc(2026, 1, 1) }
  let(:request) { Rack::MockRequest.new(described_class.new) }

  before do
    allow(Time).to receive(:now).and_return(clock)
    federation.auto_configure(issuer: "https://rp.example.org", signing_key: OpenSSL::PKey::RSA.new(2048),
      metadata: {openid_relying_party: {redirect_uris: ["https://rp.example.org/cb"]}})
    config.signed_jwks_expiration_seconds = 30
    config.jwks_cache_ttl = 20
    OmniauthOpenidFederation::CacheAdapter.adapter = ActiveSupport::Cache::MemoryStore.new
  end

  after do
    OmniauthOpenidFederation::CacheAdapter.reset!
  end

  it "rejects a cached entity statement signed by the same issuer as the signed key set" do
    cache_key = OmniauthOpenidFederation::Cache.key_for_served_signed_jwks(config.issuer)
    OmniauthOpenidFederation::CacheAdapter.write(cache_key, federation.generate_entity_statement)
    response = request.get("/signed-jwks.json")
    expect(JWT.decode(response.body, config.private_key, true, algorithm: "RS256").last["typ"]).to eq("JWT")
  end

  it "limits caching to the lifetime of a short-lived entity statement" do
    config.expiration_seconds = 10
    expect(request.get("/openid-federation")["cache-control"]).to eq("public, max-age=10")
  end

  it "refuses to publish a private JWK on any route" do
    config.jwks = {keys: [config.jwks[:keys].first.merge(d: "private-placeholder")]}
    aggregate_failures do
      %w[/jwks.json /signed-jwks.json /openid-federation].each do |path|
        expect(request.get(path).status).to eq(503)
      end
    end
  end

  it "rejects private or symmetric key material supplied separately" do
    config.current_jwks_proc = -> { {"keys" => [{"kty" => "oct", "k" => "placeholder"}]} }
    config.signed_jwks_payload = {"keys" => [{"kty" => "RSA", "p" => "placeholder"}]}
    expect(request.get("/jwks.json").status).to eq(503)
    expect(request.get("/signed-jwks.json").status).to eq(503)
  end

  it "refreshes the issuer cache when the configured public keys change" do
    key = OmniauthOpenidFederation::Cache.key_for_served_jwks(config.issuer)
    OmniauthOpenidFederation::CacheAdapter.write(key, '{"keys":[]}')
    response = request.get("/jwks.json")
    expect(OmniauthOpenidFederation::CacheAdapter.read(key)).to eq(response.body)
    expect(JSON.parse(response.body)["keys"]).not_to be_empty
  end

  it "replaces malformed cache entries" do
    key = OmniauthOpenidFederation::Cache.key_for_served_signed_jwks(config.issuer)
    OmniauthOpenidFederation::CacheAdapter.write(key, "W10.e30.invalid")
    expect(request.get("/signed-jwks.json").status).to eq(200)
  end

  it "limits advertised freshness to the remaining cache lifetime" do
    first = request.get("/signed-jwks.json")
    allow(Time).to receive(:now).and_return(clock + 14)
    second = request.get("/signed-jwks.jwt")
    expect(second.body).to eq(first.body)
    expect(second["cache-control"]).to eq("public, max-age=6")
  end

  it "renews a signed set when the token expires before the cache" do
    config.jwks_cache_ttl = 90
    first = request.get("/signed-jwks.json")
    allow(Time).to receive(:now).and_return(clock + 31)
    second = request.get("/signed-jwks.json")
    expect(second.body).not_to eq(first.body)
    expect(second["cache-control"]).to eq("public, max-age=30")
  end

  [10, 40].each do |cache_seconds|
    it "bounds freshness before and at the earlier deadline with TTL #{cache_seconds}", :aggregate_failures do
      config.jwks_cache_ttl = cache_seconds
      lifetime = [cache_seconds, config.signed_jwks_expiration_seconds].min
      [0, lifetime - 1, lifetime].each do |elapsed|
        allow(Time).to receive(:now).and_return(clock + elapsed)
        response = request.get("/signed-jwks.json")
        payload = JWT.decode(response.body, config.private_key.public_key, true, algorithm: "RS256").first
        now = clock.to_i + elapsed
        remaining = [payload.fetch("iat") + cache_seconds, payload.fetch("exp")].min - now
        expect(remaining).to eq(lifetime - elapsed % lifetime)
        expect(response["cache-control"]).to eq("public, max-age=#{remaining}")
      end
    end
  end

  it "uses a replacement signer for the same issuer" do
    request.get("/signed-jwks.json")
    replacement = OpenSSL::PKey::RSA.new(2048)
    config.private_key = replacement
    response = request.get("/signed-jwks.json")
    expect(JWT.decode(response.body, replacement.public_key, true, algorithm: "RS256").first["iss"]).to eq(config.issuer)
  end

  it "serves the current key set on both paths after rotation" do
    request.get("/jwks.json")
    request.get("/signed-jwks.json")
    updated = {"keys" => [config.jwks[:keys].first.merge(kid: "updated").transform_keys(&:to_s)]}
    config.signed_jwks_payload_proc = config.current_jwks_proc = -> { updated }
    plain = request.get("/jwks.json")
    signed = request.get("/signed-jwks.json")
    aggregate_failures do
      expect(JSON.parse(plain.body)).to eq(updated)
      expect(plain["cache-control"]).to eq("public, max-age=20")
      expect(JWT.decode(signed.body, config.private_key, true, algorithm: "RS256").first["jwks"]).to eq(updated)
    end
  end
end
