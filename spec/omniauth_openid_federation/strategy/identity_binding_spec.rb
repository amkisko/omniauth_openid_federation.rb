require "spec_helper"

RSpec.describe OmniAuth::Strategies::OpenIDFederation, type: :strategy do
  let(:client_id) { "123" }
  let(:key) { JWT::JWK.new(private_key) }
  let(:claims) { {iss: provider_issuer, sub: "42", aud: client_id, iat: Time.now.to_i, exp: Time.now.to_i + 60} }

  around do |example|
    test_mode = OmniAuth.config.test_mode
    on_failure = OmniAuth.config.on_failure
    OmniAuth.config.test_mode = false
    OmniAuth.config.on_failure = ->(env) { [401, {}, [env["omniauth.error"].message]] }
    example.run
  ensure
    OmniAuth.config.test_mode = test_mode
    OmniAuth.config.on_failure = on_failure
  end

  def stub_identity_provider(overrides, userinfo)
    token = JWT::Token.new(payload: claims.merge(overrides), header: {kid: key.kid})
    token.sign!(key: private_key, algorithm: "RS256")
    stub_provider_endpoints(provider_issuer: provider_issuer, id_token: token.jwt,
      entity_statement: create_valid_entity_statement(issuer: provider_issuer, private_key: private_key))
    if userinfo
      stub_request(:get, "#{provider_issuer}/oauth2/userinfo")
        .to_return(body: userinfo.to_json, headers: {"Content-Type" => "application/json"})
    end
  end

  def callback(overrides = {}, userinfo: nil)
    stub_identity_provider(overrides, userinfo)
    app = ->(env) { [200, {}, [env.fetch("omniauth.auth").uid, env.fetch("omniauth.auth").info.name]] }
    strategy = build_decode_strategy(app, fetch_userinfo: !userinfo.nil?,
      client_options: relative_path_client_options(userinfo_endpoint: "/oauth2/userinfo"))
    strategy.call(Rack::MockRequest.env_for("/auth/openid_federation/callback?state=test&code=code",
      "rack.session" => {"omniauth.state" => "test"}))
  end

  it "accepts matching string subjects and an audience array" do
    expect(callback({aud: [client_id]}, userinfo: {sub: "42", name: "Ada"})).to eq([200, {}, ["42", "Ada"]])
  end

  it "exchanges at most one code for a consumed session state", :aggregate_failures do
    stub_identity_provider({}, nil)
    strategy = build_decode_strategy(->(_) { [200, {}, []] },
      fetch_userinfo: false, client_options: relative_path_client_options)
    session = {"omniauth.state" => "pending"}
    statuses = %w[other pending pending].map do |state|
      path = "/auth/openid_federation/callback?state=#{state}&code=code"
      strategy.call(Rack::MockRequest.env_for(path, "rack.session" => session)).first
    end
    expect(statuses).to eq([401, 200, 401])
    expect(a_request(:post, provider_token_endpoint)).to have_been_made.once
  end

  it "rejects a numeric UserInfo subject even when its decimal representation matches" do
    expect(callback(userinfo: {sub: 42, name: "Other"}).last).to eq(["UserInfo sub must match ID token sub"])
  end

  [42, "", "a" * 256, "é"].each do |subject|
    it "rejects a malformed ID token subject without UserInfo (#{subject.inspect[0, 10]})" do
      expect(callback({sub: subject}).last).to eq(["Invalid ID token subject"])
    end
  end

  it "rejects a numeric audience even when its decimal representation matches" do
    expect(callback({aud: 123}).last).to eq(["Invalid ID token audience"])
  end

  it "rejects mixed audience types even when the client is listed" do
    expect(callback({aud: [client_id, 42]}).last).to eq(["Invalid ID token audience"])
  end

  it "rejects a non-numeric issue time" do
    expect(callback({iat: "yesterday"}).last).to eq(["Invalid ID token timestamps"])
  end

  it "rejects a non-numeric not-before claim", :aggregate_failures do
    status, _, body = callback({nbf: "tomorrow"})
    expect(status).to eq(401)
    expect(body).to eq(["Invalid ID token timestamps"])
  end

  it "rejects a string expiration time" do
    expect(callback({exp: (Time.now.to_i + 60).to_s}).last).to eq(["Invalid ID token timestamps"])
  end
end
