# frozen_string_literal: true

require "spec_helper"
require_relative "../../support/shared_contexts/provider_refresh"

RSpec.describe OmniauthOpenidFederation::Jwks::Fetch do
  include_context "controlled provider refresh"

  %w[first second third].permutation.each do |order|
    it "keeps the third request when three cold reads finish in order #{order.join(", ")}" do
      requests = {"first" => start, "second" => start, "third" => start}
      observed = order.map { |name| requests.fetch(name).resume(response(name)) }
      expect(observed).to eq(order)
      expect(fetch).to eq("third")
      expect(endpoint).to have_been_requested.times(3)
    end
  end

  %i[plain verified signed].each do |mode|
    it "keeps a forced #{mode} refresh when the preceding read returns later" do
      options = (mode == :signed) ? {cache_key: "custom-slot"} : {}
      old = start(mode, **options)
      recent = start(mode, **options, force_refresh: true)
      recent.resume(response("new", signed: mode != :plain))
      old.resume(response("old", signed: mode != :plain))
      expect(fetch(mode, **options)).to eq("new")
      expect(endpoint).to have_been_requested.twice
    end
  end

  it "does not resurrect a deleted standard entry" do
    old = start
    OmniauthOpenidFederation::Cache.delete_jwks(uri)
    old.resume(response("old"))
    expect(start.resume(response("new"))).to eq("new")
  end

  it "does not resurrect a deleted signed entry" do
    old = start(:signed)
    OmniauthOpenidFederation::Cache.delete_signed_jwks(uri, entity_jwks: verifiers)
    old.resume(response("old", signed: true))
    expect(start(:signed).resume(response("new", signed: true))).to eq("new")
  end

  it "keeps retry ownership with the original request" do
    OmniauthOpenidFederation.configure { |config| config.rotate_on_errors = true }
    old = start
    start(force_refresh: true).resume(response("new"))
    expect(old.resume(status: 401)).to eq(:waiting)
    old.resume(response("retry"))
    expect(fetch).to eq("new")
    expect(endpoint).to have_been_requested.times(3)
  end

  it "requires a new fetch when the latest refresh failed" do
    old = start
    recent = start(force_refresh: true)
    expect { recent.resume(status: 500) }.to raise_error(OmniauthOpenidFederation::FetchError)
    old.resume(response("old"))
    expect(start.resume(response("fresh"))).to eq("fresh")
  end

  it "checks the deadline after the last cache read" do
    start(cache_ttl: 1).resume(response("old"))
    reads = 0
    allow(adapter).to receive(:read).and_wrap_original do |read, name|
      reads += 1
      allow(Time).to receive(:now).and_return(Time.utc(2026, 12, 19, 0, 0, 1)) if reads == 2
      read.call(name)
    end
    expect(start.resume(response("new"))).to eq("new")
  end

  it "does not return an expired signed response after a slow cache write" do
    request = start(:signed)
    payload = {jwks: {keys: [{kid: "short"}]}, exp: Time.now.to_i + 1}
    token = JWT.encode(payload, signer, "RS256", kid: key.kid)
    allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
      write.call(*args, **options).tap do
        allow(Time).to receive(:now).and_return(Time.at(payload[:exp]).utc)
      end
    end
    expect { request.resume(body: token) }.to raise_error(OmniauthOpenidFederation::ValidationError)
  end
end
