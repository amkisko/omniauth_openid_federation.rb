# frozen_string_literal: true

require_relative "../memory_adapter"

RSpec.shared_context "controlled provider refresh" do
  include MemoryAdapter

  let(:uri) { "https://keys.7c3e9a1b/set" }
  let(:data) { {} }
  let(:adapter) { memory_adapter(data) }
  let(:endpoint) { stub_request(:get, uri).to_return { Fiber.yield(:waiting) } }
  let(:signer) { OpenSSL::PKey::RSA.new(2048) }
  let(:key) { JWT::JWK.new(signer.public_key) }
  let(:verifiers) { {keys: [key.export]} }

  before do
    OmniauthOpenidFederation::Configuration.reset!
    OmniauthOpenidFederation::CacheAdapter.adapter = adapter
    allow(Time).to receive(:now).and_return(Time.utc(2026, 12, 19))
    endpoint
  end

  after do
    OmniauthOpenidFederation::CacheAdapter.reset!
    OmniauthOpenidFederation::Configuration.reset!
  end

  def response(name, signed: false)
    payload = {keys: [{kid: name}]}
    body = signed ? JWT.encode({jwks: payload}, signer, "RS256", kid: key.kid) : JSON.generate(payload)
    {body: body}
  end

  def fetch(mode = :plain, **options)
    keys = case mode
    when :plain then OmniauthOpenidFederation::Jwks::Fetch.run(uri, **options)
    when :verified then OmniauthOpenidFederation::Jwks::Fetch.run(uri, entity_statement_keys: verifiers, **options)
    when :signed then OmniauthOpenidFederation::Federation::SignedJWKS.fetch!(uri, verifiers, **options)
    end
    keys.fetch("keys").first.fetch("kid")
  end

  def start(...)
    request = Fiber.new { fetch(...) }
    expect(request.resume).to eq(:waiting)
    request
  end
end
