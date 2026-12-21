require "spec_helper"

RSpec.describe OmniauthOpenidFederation::OidcClient do
  let(:private_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:provider_issuer) { "https://provider.example.com" }
  let(:client) do
    described_class.new(
      identifier: "test-client-id",
      secret: nil,
      redirect_uri: "https://example.com/callback",
      authorization_endpoint: "#{provider_issuer}/oauth2/authorize",
      token_endpoint: "#{provider_issuer}/oauth2/token",
      userinfo_endpoint: "#{provider_issuer}/oauth2/userinfo",
      jwks_uri: "#{provider_issuer}/.well-known/jwks.json"
    )
  end

  before do
    client.private_key = private_key
    stub_provider_endpoints(provider_issuer: provider_issuer)
  end

  describe "#access_token!" do
    it "refuses to send the token exchange to another origin", :aggregate_failures do
      destination = "https://other.7c3e9a1b/token"
      stub_request(:post, client.token_endpoint).to_return(status: 307, headers: {"Location" => destination})
      redirected = stub_request(:any, destination).to_return(
        body: JSON.generate(access_token: "unused"), headers: {"Content-Type" => "application/json"}
      )
      client.authorization_code = "test-code"

      expect { client.access_token! }.to raise_error(OAuth2::Error)
      expect(redirected).not_to have_been_requested
    end

    it "exchanges authorization code using private_key_jwt" do
      id_token = JWT.encode({sub: "user-123"}, private_key, "RS256")
      form = nil
      stub_request(:post, client.token_endpoint).to_return do |request|
        form = URI.decode_www_form(request.body).to_h
        {
          status: 200,
          body: {
            access_token: "access-token-value",
            token_type: "Bearer",
            expires_in: 3600,
            id_token: id_token
          }.to_json,
          headers: {"Content-Type" => "application/json"}
        }
      end

      client.authorization_code = "auth-code"
      client.redirect_uri = "https://example.com/callback"

      access_token = client.access_token!(:jwt_bearer)

      assertion = JWT.decode(form.fetch("client_assertion"), private_key.public_key, true, algorithms: ["RS256"]).first
      expect(form["client_id"]).to eq(client.identifier)
      expect(assertion.values_at("iss", "sub")).to eq([client.identifier, client.identifier])
      expect(access_token).to be_a(OmniauthOpenidFederation::AccessToken)
      expect(access_token.access_token).to eq("access-token-value")
      expect(access_token.id_token).to eq(id_token)
    end
  end
end
