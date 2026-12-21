require_relative "trust_chain_signature"

require "cgi"
require "json"
require "base64"
require "jwt"
require_relative "entity_statement"
require_relative "entity_statement_validator"
require_relative "../http_client"
require_relative "../logger"
require_relative "../errors"
require_relative "../utils"
require_relative "../string_helpers"
require_relative "../key_extractor"

# Trust Chain Resolver for OpenID Federation 1.0
# @see https://openid.net/specs/openid-federation-1_0.html#section-10 Section 10: Trust Chain Resolution
#
# Resolves trust chains from a Leaf Entity up to a Trust Anchor by:
# 1. Fetching the Leaf Entity's Entity Configuration
# 2. Following authority_hints to fetch Subordinate Statements
# 3. Validating each statement in the chain
# 4. Continuing until a Trust Anchor is reached
#
# @example Resolve a trust chain
#   resolver = TrustChainResolver.new(
#     leaf_entity_id: "https://rp.example.com",
#     trust_anchors: [
#       {
#         entity_id: "https://ta.example.com",
#         jwks: trust_anchor_jwks
#       }
#     ]
#   )
#   trust_chain = resolver.resolve!
module OmniauthOpenidFederation
  module Federation
    # Trust Chain Resolver for OpenID Federation 1.0
    #
    # Resolves and validates trust chains from a Leaf Entity to a Trust Anchor.
    class TrustChainResolver
      include TrustChainSignature

      # Initialize resolver
      #
      # @param leaf_entity_id [String] Entity Identifier of the Leaf Entity
      # @param trust_anchors [Array<Hash>] Array of Trust Anchor configurations
      #   Each hash must have:
      #   - :entity_id or "entity_id" - Trust Anchor Entity Identifier
      #   - :jwks or "jwks" - Trust Anchor JWKS for validation
      # @param max_chain_length [Integer] Maximum chain length to prevent infinite loops (default: 10)
      # @param timeout [Integer] HTTP request timeout in seconds (default: 10)
      def initialize(leaf_entity_id:, trust_anchors:, max_chain_length: 10, timeout: 10)
        @leaf_entity_id = leaf_entity_id
        @trust_anchors = normalize_trust_anchors(trust_anchors)
        @max_chain_length = max_chain_length
        @timeout = timeout
      end

      # Return the leaf configuration and successive subordinate statements in hint order.
      def resolve!
        leaf = fetch_entity_configuration(@leaf_entity_id)
        configurations = {@leaf_entity_id => leaf}
        edges = {}
        depths = {@leaf_entity_id => 1}
        chain = [leaf]
        stack = [[@leaf_entity_id, hints_for(leaf)]]
        failure = "Could not resolve trust chain from #{@leaf_entity_id}: no valid authority found"

        until stack.empty?
          subject, hints = stack.last
          return chain if trust_anchor_for(subject)

          if hints.empty? || chain.length >= @max_chain_length
            failure = dead_end(subject, configurations.fetch(subject), hints, failure)
            stack.pop
            chain.pop
            next
          end

          issuer = hints.pop
          # A shorter prefix can reach the anchor within the remaining depth budget.
          next if depths.fetch(issuer, Float::INFINITY) <= chain.length + 1

          edge = [issuer, subject]
          statement = edges.fetch(edge) { edges[edge] = validated_edge(issuer, subject, configurations) }
          next unless statement

          chain << statement
          depths[issuer] = chain.length
          stack << [issuer, hints_for(configurations.fetch(issuer))]
        end
        raise ValidationError, failure
      end

      private

      def dead_end(subject, configuration, hints, failure)
        return "Trust chain length exceeds maximum (#{@max_chain_length})" if hints.any?
        return failure if extract_authority_hints(configuration)

        "Entity #{subject} has no authority_hints and is not a Trust Anchor"
      end

      def hints_for(configuration)
        (extract_authority_hints(configuration) || []).reverse
      end

      def validated_edge(issuer, subject, configurations)
        configurations[issuer] = fetch_entity_configuration(issuer) unless configurations.key?(issuer)
        config = configurations[issuer]
        return unless config

        statement = fetch_subordinate_statement(issuer: issuer, subject: subject, issuer_config: config)
        validate_entity_statement(statement, config, subject_config: configurations.fetch(subject),
          expected_issuer: issuer, expected_subject: subject)
        statement
      rescue ValidationError, FetchError, SignatureError => error
        configurations[issuer] = nil unless configurations.key?(issuer)
        OmniauthOpenidFederation::Logger.warn("[TrustChainResolver] Failed to resolve via #{issuer}: #{error.message}")
        OmniauthOpenidFederation::Instrumentation.notify_trust_chain_validation_failed(
          entity_id: subject, trust_anchor: issuer, validation_step: "subordinate_statement_validation",
          error_message: error.message, error_class: error.class.name
        )
        nil
      end

      def normalize_trust_anchors(trust_anchors)
        trust_anchors.map do |ta|
          {
            entity_id: ta[:entity_id] || ta["entity_id"],
            jwks: ta[:jwks] || ta["jwks"]
          }
        end
      end

      def fetch_entity_configuration(entity_id)
        entity_statement_url = OmniauthOpenidFederation::Utils.build_entity_statement_url(entity_id)
        OmniauthOpenidFederation::Logger.debug("[TrustChainResolver] Fetching Entity Configuration from: #{entity_statement_url}")

        begin
          config = EntityStatement.fetch!(entity_statement_url, timeout: @timeout)
          assert_entity_configuration_ids!(config, entity_id)
          validate_entity_statement(config, nil)
          config
        rescue OmniauthOpenidFederation::NetworkError => e
          raise FetchError, "Failed to fetch entity configuration from #{entity_statement_url}: #{e.message}"
        end
      end

      def assert_entity_configuration_ids!(config, expected_entity_id)
        parsed = config.parse
        iss = entity_issuer(parsed)
        sub = field(parsed, :sub)

        unless iss == expected_entity_id && sub == expected_entity_id
          raise ValidationError,
            "Entity configuration iss/sub must equal requested entity id '#{expected_entity_id}' (iss=#{iss}, sub=#{sub})"
        end
      end

      def fetch_subordinate_statement(issuer:, subject:, issuer_config:)
        fetch_endpoint = extract_fetch_endpoint(issuer_config)

        unless fetch_endpoint
          raise FetchError, "Issuer #{issuer} does not provide a fetch endpoint"
        end

        fetch_url = "#{fetch_endpoint}?iss=#{CGI.escape(issuer)}&sub=#{CGI.escape(subject)}"
        OmniauthOpenidFederation::Logger.debug("[TrustChainResolver] Fetching Subordinate Statement from: #{fetch_url}")

        begin
          response = HttpClient.get(fetch_url, timeout: @timeout)
          unless response.status.success?
            raise FetchError, "Failed to fetch subordinate statement from #{fetch_url}: HTTP #{response.status}"
          end

          subordinate_statement_jwt = response.body.to_s
          EntityStatement.new(subordinate_statement_jwt)
        rescue OmniauthOpenidFederation::NetworkError => e
          raise FetchError, "Failed to fetch subordinate statement from #{fetch_url}: #{e.message}"
        end
      end

      def extract_fetch_endpoint(entity_config)
        parsed = entity_config.parse
        payload = entity_config.decode_payload
        metadata = field(payload, :metadata) || {}
        federation_entity = field(metadata, :federation_entity) || {}
        openid_provider = field(metadata, :openid_provider) || {}

        endpoint = field(federation_entity, :federation_fetch_endpoint) || field(openid_provider, :federation_fetch_endpoint)

        return endpoint if StringHelpers.present?(endpoint)

        issuer = entity_issuer(parsed)
        return nil unless issuer

        "#{issuer}/.well-known/openid-federation/fetch"
      end

      def extract_authority_hints(entity_config)
        parsed = entity_config.parse
        parsed[:authority_hints] || parsed["authority_hints"]
      end

      def validate_entity_statement(statement, issuer_config, subject_config: nil, expected_issuer: nil, expected_subject: nil)
        validator = EntityStatementValidator.new(
          jwt_string: statement.entity_statement,
          issuer_entity_configuration: issuer_config,
          subject_entity_configuration: subject_config
        )
        validator.validate!

        if expected_issuer || expected_subject
          parsed = statement.parse
          iss = entity_issuer(parsed)
          sub = parsed[:sub] || parsed["sub"]

          if expected_issuer && iss != expected_issuer
            raise ValidationError, "Subordinate statement iss '#{iss}' does not match expected issuer '#{expected_issuer}'"
          end
          if expected_subject && sub != expected_subject
            raise ValidationError, "Subordinate statement sub '#{sub}' does not match expected subject '#{expected_subject}'"
          end
        end

        verify_entity_statement_signature!(statement, issuer_config)
      end

      def normalize_jwks(jwks)
        return {} if jwks.nil?
        return jwks if jwks.is_a?(Hash)
        return {"keys" => jwks} if jwks.is_a?(Array)

        {}
      end

      def trust_anchor_for(entity_id)
        @trust_anchors.find { |ta| ta[:entity_id] == entity_id }
      end
    end
  end
end
