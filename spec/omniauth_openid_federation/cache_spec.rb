require "spec_helper"
require "open3"

RSpec.describe OmniauthOpenidFederation::Cache do
  describe ".key_for_jwks" do
    it "generates consistent cache key for JWKS URI" do
      uri = "https://example.com/.well-known/jwks.json"
      key1 = described_class.key_for_jwks(uri)
      key2 = described_class.key_for_jwks(uri)

      aggregate_failures do
        expect(key1).to eq(key2)
        expect(key1).to start_with("omniauth_openid_federation:jwks:")
      end
    end

    it "generates different keys for different URIs" do
      uri1 = "https://example.com/.well-known/jwks.json"
      uri2 = "https://other.com/.well-known/jwks.json"
      key1 = described_class.key_for_jwks(uri1)
      key2 = described_class.key_for_jwks(uri2)

      expect(key1).not_to eq(key2)
    end
  end

  describe ".key_for_signed_jwks" do
    it "rejects ambiguous field names before selecting a verifier cache entry" do
      keys = {"keys" => [{"kid" => "first"}], :keys => [{kid: "second"}]}
      expect {
        described_class.key_for_signed_jwks("https://keys.7c3e9a1b/set", entity_jwks: keys)
      }.to raise_error(OmniauthOpenidFederation::ValidationError)
    end

    it "generates the same key for reordered nested fields in standalone Ruby" do
      script = <<~RUBY
        require "omniauth_openid_federation"
        cache = OmniauthOpenidFederation::Cache
        uri = "https://example.com/keys"
        puts cache.key_for_signed_jwks(uri, entity_jwks: {"keys" => [{"kty" => "RSA", "kid" => "a"}]})
        puts cache.key_for_signed_jwks(uri, entity_jwks: {keys: [{kid: "a", kty: "RSA"}]})
      RUBY
      output, error, status = Open3.capture3(Gem.ruby, "-I", File.expand_path("../../lib", __dir__), "-e", script)

      expect(status).to be_success, error
      keys = output.lines(chomp: true)
      expect(keys.size).to eq(2)
      expect(keys.first).to eq(keys.last)
    end

    it "distinguishes false from null in key metadata" do
      uri = "https://example.com/keys"
      disabled = described_class.key_for_signed_jwks(uri, entity_jwks: {"keys" => [{"enabled" => false}]})
      unspecified = described_class.key_for_signed_jwks(uri, entity_jwks: {"keys" => [{"enabled" => nil}]})

      expect(disabled).not_to eq(unspecified)
    end

    it "generates consistent cache key for signed JWKS URI" do
      uri = "https://example.com/.well-known/signed-jwks.json"
      key1 = described_class.key_for_signed_jwks(uri)
      key2 = described_class.key_for_signed_jwks(uri)

      aggregate_failures do
        expect(key1).to eq(key2)
        expect(key1).to start_with("omniauth_openid_federation:signed_jwks:")
      end
    end

    it "scopes the cache key by entity JWKS used for verification" do
      uri = "https://example.com/.well-known/signed-jwks.json"
      key_a = described_class.key_for_signed_jwks(uri, entity_jwks: {"keys" => [{"kid" => "a"}]})
      key_b = described_class.key_for_signed_jwks(uri, entity_jwks: {"keys" => [{"kid" => "b"}]})

      expect(key_a).not_to eq(key_b)
    end
  end

  describe ".key_for_served_jwks" do
    it "generates consistent issuer-scoped cache key for served JWKS" do
      issuer = "https://rp.example.com"
      key1 = described_class.key_for_served_jwks(issuer)
      key2 = described_class.key_for_served_jwks(issuer)

      aggregate_failures do
        expect(key1).to eq(key2)
        expect(key1).to start_with("federation:jwks:")
      end
    end

    it "generates different keys for different issuers" do
      key1 = described_class.key_for_served_jwks("https://rp.example.com")
      key2 = described_class.key_for_served_jwks("https://other.example.com")

      expect(key1).not_to eq(key2)
    end
  end

  describe ".key_for_served_signed_jwks" do
    it "generates consistent issuer-scoped cache key for served signed JWKS" do
      issuer = "https://rp.example.com"
      key1 = described_class.key_for_served_signed_jwks(issuer)
      key2 = described_class.key_for_served_signed_jwks(issuer)

      aggregate_failures do
        expect(key1).to eq(key2)
        expect(key1).to start_with("federation:signed_jwks:")
      end
    end
  end

  describe ".delete_jwks" do
    it "deletes JWKS cache when cache adapter is available" do
      if OmniauthOpenidFederation::CacheAdapter.available?
        uri = "https://example.com/.well-known/jwks.json"
        cache_key = described_class.key_for_jwks(uri)
        OmniauthOpenidFederation::CacheAdapter.write(cache_key, {test: "data"})

        described_class.delete_jwks(uri)

        expect(OmniauthOpenidFederation::CacheAdapter.read(cache_key)).to be_nil
      end
    end

    it "does nothing when cache adapter is not available" do
      unless OmniauthOpenidFederation::CacheAdapter.available?
        expect { described_class.delete_jwks("https://example.com/jwks.json") }.not_to raise_error
      end
    end
  end

  describe ".delete_signed_jwks" do
    it "deletes signed JWKS cache when cache adapter is available" do
      if OmniauthOpenidFederation::CacheAdapter.available?
        uri = "https://example.com/.well-known/signed-jwks.json"
        cache_key = described_class.key_for_signed_jwks(uri)
        OmniauthOpenidFederation::CacheAdapter.write(cache_key, {test: "data"})

        described_class.delete_signed_jwks(uri)

        expect(OmniauthOpenidFederation::CacheAdapter.read(cache_key)).to be_nil
      end
    end
  end
end
