# frozen_string_literal: true

require_relative "pressure_meter"
require_relative "../lib/omniauth_openid_federation/cache"
require_relative "../lib/omniauth_openid_federation/jwks/provider_cache"
require_relative "../spec/support/memory_adapter"

module ProviderRefreshBenchmark
  extend PressureMeter
  extend MemoryAdapter

  STAGES = %i[refresh_ns hit_ns].freeze
  FILE_STORE = ENV.fetch("STORE", "memory") == "file"
  LIMITS = File.join(__dir__, FILE_STORE ? "provider_file_limits.json" : "provider_refresh_limits.json")
  CACHE = OmniauthOpenidFederation::Jwks::ProviderCache
  SCOPE = OmniauthOpenidFederation::Cache.key_for_jwks("https://keys.7c3e9a1b/set")
  RESPONSES = Array.new(2) do |generation|
    {"keys" => Array.new(4) do |index|
      {"kty" => "RSA", "kid" => "key-#{generation}-#{index}", "use" => "sig", "e" => "AQAB", "n" => "A" * 342}
    end}
  end

  def self.execute
    if FILE_STORE
      require "active_support"
      require "active_support/cache"
      require "tmpdir"
      return Dir.mktmpdir do |directory|
        @directory = directory
        file_store = ActiveSupport::Cache::FileStore.new(directory)
        OmniauthOpenidFederation::CacheAdapter.adapter = OmniauthOpenidFederation::CacheAdapter::RailsCacheAdapter.new(file_store)
        run(baseline: 20, stress: 80)
      end
    end

    @store = {}
    OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter(@store)
    run
  ensure
    OmniauthOpenidFederation::CacheAdapter.reset!
  end

  def self.exercise(stages)
    expected = RESPONSES[stages[:hit_ns].length % 2]
    start = clock
    CACHE.new(SCOPE).fetch(force_refresh: true) { [CACHE.plain(expected), nil] }
    middle = clock
    result = CACHE.new(SCOPE).fetch(force_refresh: false) { raise "unexpected cache miss" }
    finish = clock
    stages[:refresh_ns] << middle - start
    stages[:hit_ns] << finish - middle
    raise "wrong generation" unless result == expected
  end

  def self.measure(ops)
    super.tap do |sample|
      if FILE_STORE
        files = Dir.glob(File.join(@directory, "**", "*")).select { |path| File.file?(path) }
        raise "unbounded cache" if files.size > 2
        sample[:file_bytes] = files.sum { |path| File.size(path) }
      else
        raise "unbounded cache" if @store.size > 2
      end
    end
  end
end

ProviderRefreshBenchmark.execute if __FILE__ == $PROGRAM_NAME
