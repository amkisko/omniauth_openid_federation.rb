# frozen_string_literal: true

require "tmpdir"
require_relative "pressure_meter"
require_relative "../lib/omniauth_openid_federation/relying_party_key_store"

module KeyPairBenchmark
  extend PressureMeter

  STAGES = %i[store_ns load_ns].freeze
  LIMITS = File.join(__dir__, "key_pair_limits.json")

  def self.execute(directory)
    @directory = directory
    @store = OmniauthOpenidFederation::RelyingPartyKeyStore::FileStore.new(
      signing_path: File.join(directory, "sign.pem"),
      encryption_path: File.join(directory, "encrypt.pem")
    )
    @first = OpenSSL::PKey::RSA.new(2048)
    @second = OpenSSL::PKey::RSA.new(2048)
    run(baseline: 40, stress: 160)
  end

  def self.exercise(stages)
    @first, @second = @second, @first
    start = clock
    @store.store(signing_key: @first, encryption_key: @second)
    middle = clock
    record = @store.load
    finish = clock
    stages[:store_ns] << middle - start
    stages[:load_ns] << finish - middle
    raise "mixed signing generation" unless record.signing_key.n == @first.n
    raise "mixed encryption generation" unless record.encryption_key.n == @second.n
  end

  def self.measure(ops)
    super.tap do
      raise "unexpected files" unless Dir.children(@directory).sort == %w[encrypt.pem sign.pem]
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  Dir.mktmpdir do |directory|
    KeyPairBenchmark.execute(directory)
  end
end
