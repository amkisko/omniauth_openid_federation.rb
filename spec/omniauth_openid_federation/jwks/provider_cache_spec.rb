# frozen_string_literal: true

require "spec_helper"
require_relative "../../support/memory_adapter"

RSpec.describe OmniauthOpenidFederation::Jwks::Fetch do
  include MemoryAdapter

  let(:uri) { "https://keys.7c3e9a1b/set" }
  let(:issuer_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:verifiers) { {keys: [JWT::JWK.new(issuer_key.public_key).export]} }
  let(:start) { Time.utc(2026, 1, 1) }
  let(:endpoint) { stub_request(:get, uri) }

  before do
    OmniauthOpenidFederation::Configuration.reset!
    OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter({})
    travel(0)
  end

  after do
    OmniauthOpenidFederation::Configuration.reset!
    OmniauthOpenidFederation::CacheAdapter.reset!
  end

  def travel(seconds)
    allow(Time).to receive(:now).and_return(start + seconds)
  end

  def signed(label, lifetime: 10, nested: true, key: issuer_key)
    payload = {keys: [{kid: label}]}
    payload = {jwks: payload} if nested
    payload[:exp] = start.to_i + lifetime if lifetime
    {body: JWT.encode(payload, key, "RS256", kid: JWT::JWK.new(key.public_key).kid)}
  end

  def read_keys(mode, keys: verifiers, **options)
    case mode
    when :signed
      OmniauthOpenidFederation::Federation::SignedJWKS.fetch!(uri, keys, **options)
    when :verified
      described_class.run(uri, entity_statement_keys: keys, **options)
    when :plain
      described_class.run(uri, **options)
    end
  end

  def label(...)
    read_keys(...).fetch("keys").first.fetch("kid")
  end

  %i[signed verified].product([true, false]).each do |mode, nested|
    it "refreshes #{mode} at signed expiry with nested=#{nested} even without adapter eviction" do
      endpoint.to_return(signed("one", nested: nested), signed("two", nested: nested, lifetime: 30))
      expect(label(mode, cache_ttl: 60)).to eq("one")
      travel(9)
      expect(label(mode)).to eq("one")
      travel(10)
      expect(label(mode)).to eq("two")
      expect(endpoint).to have_been_requested.twice
    end
  end

  %i[signed verified plain].each do |mode|
    it "publishes the successful #{mode} retry for the next consumer" do
      OmniauthOpenidFederation.configure { |config| config.rotate_on_errors = true }
      response = (mode == :plain) ? {body: JSON.generate(keys: [{kid: "new"}])} : signed("new", nested: false)
      endpoint.to_return({status: 401}, response)
      expect(label(mode)).to eq("new")
      expect(label(mode)).to eq("new")
      expect(endpoint).to have_been_requested.twice
    end
  end

  %i[signed verified].each do |mode|
    it "binds #{mode} cache hits to the current verifiers" do
      other = OpenSSL::PKey::RSA.new(2048)
      options = (mode == :signed) ? {cache_key: "shared"} : {}
      endpoint.to_return(signed("old", nested: false), signed("new", nested: false, key: other))
      expect(label(mode, **options)).to eq("old")
      expect(label(mode, keys: {keys: [JWT::JWK.new(other.public_key).export]}, **options)).to eq("new")
    end
  end

  it "keeps a plain response separate from a verified request at the same URI" do
    endpoint.to_return(
      {body: JSON.generate(keys: [{kid: "plain"}])},
      signed("verified", nested: false),
      {body: JSON.generate(keys: [{kid: "refetched"}])}
    )
    expect(label(:plain)).to eq("plain")
    expect(label(:verified)).to eq("verified")
    expect(label(:plain)).to eq("plain")
    expect(endpoint).to have_been_requested.twice
  end

  [nil, 4, 8].repeated_permutation(3) do |lifetime, writer, reader|
    it "limits reuse for exp=#{lifetime.inspect}, writer=#{writer.inspect}, reader=#{reader.inspect}" do
      endpoint.to_return(signed("one", lifetime: lifetime), signed("two", lifetime: 100))
      expect(label(:signed, cache_ttl: writer)).to eq("one")
      deadline = [lifetime, writer, reader].compact.min
      travel((deadline || 100) - 1)
      expect(label(:signed, cache_ttl: reader)).to eq("one")
      travel(deadline || 100)
      expected = deadline ? "two" : "one"
      expect(label(:signed, cache_ttl: reader)).to eq(expected)
    end
  end

  it "refreshes when the clock moves behind the cache write" do
    endpoint.to_return(signed("one"), signed("two"))
    expect(label(:signed)).to eq("one")
    travel(-1)
    expect(label(:signed)).to eq("two")
  end

  it "isolates mutable results even on a cache that stores references" do
    endpoint.to_return(signed("original"))
    read_keys(:signed)["keys"].clear
    read_keys(:signed)["keys"].first["kid"].replace("changed")
    expect(label(:signed)).to eq("original")
    expect(endpoint).to have_been_requested.once
  end

  it "shares a proactive standard refresh with the strategy when no signed endpoint is advertised" do
    endpoint.to_return(*%w[old new].map { |name| {body: JSON.generate(keys: [{kid: name}])} })
    expect(label(:plain)).to eq("old")
    Tempfile.create("statement") do |file|
      issuer = "https://issuer.7c3e9a1b"
      file.write(JWT.encode({iss: issuer, sub: issuer, jwks: verifiers}, issuer_key, "RS256"))
      file.close
      OmniauthOpenidFederation::Jwks::Rotate.run(uri, entity_statement_path: file.path)
    end
    expect(label(:plain)).to eq("new")
    expect(endpoint).to have_been_requested.twice
  end

  it "propagates the second failure without caching it" do
    OmniauthOpenidFederation.configure { |config| config.rotate_on_errors = true }
    endpoint.to_return({status: 401}, {status: 403}, signed("next"))
    expect { label(:signed) }.to raise_error(OmniauthOpenidFederation::KeyRelatedError)
    expect(endpoint).to have_been_requested.twice
    expect(label(:signed)).to eq("next")
  end

  it "rejects a malformed key set before it can persist" do
    endpoint.to_return({body: JSON.generate(keys: [nil])}, {body: JSON.generate(keys: [{kid: "ok"}])})
    expect { read_keys(:plain) }.to raise_error(OmniauthOpenidFederation::ValidationError)
    expect(label(:plain)).to eq("ok")
  end
end
