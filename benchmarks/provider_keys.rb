# frozen_string_literal: true

require_relative "pressure_meter"
require_relative "../lib/omniauth_openid_federation/cache"
require_relative "../lib/omniauth_openid_federation/jwks/normalizer"

module ProviderKeysBenchmark
  extend PressureMeter

  STAGES = %i[scope_ns normalize_ns].freeze
  LIMITS = File.join(__dir__, "provider_keys_limits.json")
  ENDPOINT = "https://keys.7c3e9a1b/set"
  CACHE = OmniauthOpenidFederation::Cache
  NORMALIZER = OmniauthOpenidFederation::Jwks::Normalizer

  # Fields in wire order for the reference digest, reversed for the methods under test.
  EXPECTED = {"keys" => Array.new(6) do |index|
    {"alg" => "RS256", "e" => "AQAB", "kid" => "key-#{index}", "kty" => "RSA",
     "n" => "A" * 342, "use" => "sig", "x5c" => ["B" * 320]}
  end}
  INPUT = {keys: EXPECTED.fetch("keys").map.with_index do |key, index|
    reversed = key.to_a.reverse.to_h
    index.even? ? reversed.transform_keys(&:to_sym) : reversed
  end}
  ORIGINAL = JSON.generate(INPUT)
  SCOPE = Digest::SHA256.hexdigest("#{ENDPOINT}:#{Digest::SHA256.hexdigest(JSON.generate(EXPECTED))}")

  def self.exercise(stages)
    start = clock
    scope = CACHE.key_for_signed_jwks(ENDPOINT, entity_jwks: INPUT)
    middle = clock
    result = NORMALIZER.to_jwks_hash(INPUT)
    finish = clock
    stages[:scope_ns] << middle - start
    stages[:normalize_ns] << finish - middle
    raise "wrong verifier identity" unless scope.end_with?(SCOPE)
    raise "wrong verifier fields" unless result == EXPECTED
  end

  def self.measure(ops)
    super.tap { raise "changed input" unless JSON.generate(INPUT) == ORIGINAL }
  end
end

ProviderKeysBenchmark.run if __FILE__ == $PROGRAM_NAME
