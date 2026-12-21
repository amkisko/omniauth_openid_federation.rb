require "spec_helper"

RSpec.describe OmniAuth::Strategies::OpenIDFederation, type: :strategy do
  let(:provider_issuer) { "https://provider.71bcf42a" }
  let(:anchor) { "https://anchor.742eabc1" }
  let(:intermediate) { "https://authority.742eabc1" }
  let(:keys) { Hash.new { |hash, issuer| hash[issuer] = OpenSSL::PKey::RSA.new(2048) } }
  let(:anchors) { [{entity_id: anchor, jwks: {keys: [public_jwk(anchor)]}}] }

  def public_jwk(issuer)
    JWT::JWK.new(keys[issuer].public_key).export
  end

  def statement(issuer, subject, **claims)
    payload = {iss: issuer, sub: subject, jwks: {keys: [public_jwk(subject)]},
               iat: Time.now.to_i, exp: Time.now.to_i + 600}.merge(claims)
    JWT.encode(payload, keys[issuer], "RS256", typ: "entity-statement+jwt", kid: public_jwk(issuer)[:kid])
  end

  def configuration(issuer, hints = nil, **metadata)
    claims = {metadata: metadata}
    claims[:authority_hints] = hints if hints
    stub_request(:get, "#{issuer}/.well-known/openid-federation")
      .to_return(body: statement(issuer, issuer, **claims))
  end

  def edge(issuer, subject, **policy)
    stub_request(:get, "#{issuer}/.well-known/openid-federation/fetch")
      .with(query: {iss: issuer, sub: subject})
      .to_return(body: statement(issuer, subject, metadata_policy: {openid_provider: policy}))
  end

  def request_login(required: :userinfo_endpoint, intermediate_requires: false, **fields)
    configuration(provider_issuer, [intermediate], openid_provider: provider_openid_metadata(fields))
    configuration(intermediate, [anchor])
    configuration(anchor)
    edge(intermediate, provider_issuer, required => {essential: intermediate_requires})
    edge(anchor, intermediate, required => {essential: true})
    strategy = build_decode_strategy(nil, trust_anchors: anchors, audience: provider_issuer)
    session = {}
    env = Rack::MockRequest.env_for("/auth/openid_federation", :method => "POST",
      "rack.session" => session, "HTTP_X_CSRF_TOKEN" => Rack::Protection::AuthenticityToken.token(session))
    strategy.call(env)
  end

  around do |example|
    previous = OmniAuth.config.on_failure
    OmniAuth.config.on_failure = ->(env) { [401, {}, [env.fetch("omniauth.error").message]] }
    example.run
  ensure
    OmniAuth.config.on_failure = previous
  end

  it "redirects when the provider supplies the required field" do
    status, headers, = request_login(userinfo_endpoint: "#{provider_issuer}/userinfo")
    expect(status).to eq(302)
    expect((headers["location"] || headers["Location"]).split("?").first).to eq(provider_authorization_endpoint)
  end

  it "keeps the anchor requirement when the intermediate marks a field optional" do
    status, _, body = request_login
    expect(status).to eq(401)
    expect(body.first).to include("userinfo_endpoint")
  end

  it "evaluates policies on fields outside the endpoint projection" do
    status, = request_login(required: :scopes_supported, intermediate_requires: true, scopes_supported: %w[openid profile])
    expect(status).to eq(302)
  end

  def resolver(limit: 3)
    OmniauthOpenidFederation::Federation::TrustChainResolver.new(
      leaf_entity_id: provider_issuer, trust_anchors: anchors, max_chain_length: limit
    )
  end

  it "resolves the same path on successive calls without accumulating statements" do
    configuration(provider_issuer, [anchor])
    configuration(anchor)
    edge(anchor, provider_issuer)
    graph = resolver(limit: 2)
    2.times do
      expect(graph.resolve!.map { |item| item.parse[:issuer] }).to eq([provider_issuer, anchor])
    end
  end

  it "tries the next hint after a cycle without including the dead end in the path" do
    configuration(provider_issuer, [intermediate, anchor])
    configuration(intermediate, [provider_issuer])
    configuration(anchor)
    edge(intermediate, provider_issuer)
    edge(anchor, provider_issuer)
    expect(resolver.resolve!.map { |item| item.parse[:issuer] }).to eq([provider_issuer, anchor])
  end

  it "reconsiders a shared authority reached later within the depth limit" do
    shared = "https://shared.742eabc1"
    configuration(provider_issuer, [intermediate, shared])
    configuration(intermediate, [shared])
    shared_config = configuration(shared, [anchor])
    configuration(anchor)
    edge(intermediate, provider_issuer)
    edge(shared, intermediate)
    edge(shared, provider_issuer)
    edge(anchor, shared)
    expect(resolver.resolve!.map { |item| item.parse[:issuer] }).to eq([provider_issuer, shared, anchor])
    expect(shared_config).to have_been_requested.once
  end

  it "checks each directed edge once and keeps a failed edge local to its subject", :aggregate_failures do
    configuration(provider_issuer, [intermediate, intermediate, anchor])
    configuration(intermediate, [anchor])
    anchor_config = configuration(anchor)
    first = edge(intermediate, provider_issuer)
    failed = stub_request(:get, "#{anchor}/.well-known/openid-federation/fetch")
      .with(query: {iss: anchor, sub: intermediate}).to_return(status: 404)
    direct = edge(anchor, provider_issuer)
    expect(resolver.resolve!.map { |item| item.parse[:issuer] }).to eq([provider_issuer, anchor])
    expect([first, anchor_config, failed, direct]).to all(have_been_requested.once)
  end

  it "rejects a signed statement for a different subject on the chosen edge" do
    configuration(provider_issuer, [anchor])
    configuration(anchor)
    stub_request(:get, "#{anchor}/.well-known/openid-federation/fetch")
      .with(query: {iss: anchor, sub: provider_issuer})
      .to_return(body: statement(anchor, intermediate))
    expect { resolver.resolve! }.to raise_error(OmniauthOpenidFederation::ValidationError)
  end

  it "agrees with simple path enumeration for all 64 subgraphs", :aggregate_failures do
    other = "https://other.742eabc1"
    routes = [[intermediate, other], [intermediate], [other, intermediate], [other]]
    paths = routes.map { |via| [provider_issuer, *via, anchor] }
    edges = [[provider_issuer, intermediate], [provider_issuer, other],
      [intermediate, other], [intermediate, anchor], [other, intermediate], [other, anchor]]
    configuration(anchor)
    edges.each { |subject, issuer| edge(issuer, subject) }

    (0..edges.size).each do |size|
      edges.combination(size) do |graph|
        [provider_issuer, intermediate, other].each do |subject|
          hints = graph.filter_map { |from, to| to if from == subject }
          configuration(subject, hints.empty? ? nil : hints)
        end
        expected = paths.find { |path| path.each_cons(2).all? { |pair| graph.include?(pair) } }
        if expected
          expect(resolver(limit: 4).resolve!.map { |item| item.parse[:issuer] }).to eq(expected), graph.inspect
        else
          expect { resolver(limit: 4).resolve! }.to raise_error(OmniauthOpenidFederation::ValidationError), graph.inspect
        end
      end
    end
  end
end
