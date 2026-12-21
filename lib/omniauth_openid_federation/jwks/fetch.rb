require "jwt"
require "openssl"
require_relative "../logger"
require_relative "../errors"
require_relative "../http_client"
require_relative "../cache"
require_relative "provider_cache"
require_relative "../utils"
require_relative "../constants"
require_relative "../rate_limiter"
require_relative "normalizer"

# JWKS fetching service with support for both standard and signed JWKS
# @see https://openid.net/specs/openid-federation-1_0.html OpenID Federation 1.0 Specification
# @see https://openid.net/specs/openid-federation-1_0.html#section-5.2.1.1 Section 5.2.1.1: Usage of jwks, jwks_uri, and signed_jwks_uri
#
# Fetches JWKS from either:
# - Standard JWKS endpoint (jwks_uri) - Returns JSON directly
# - Signed JWKS endpoint (signed_jwks_uri) - Returns a JWT containing JWKS, validated using entity statement keys
#
# Cache lifetime is bounded by the signed expiry and the configured TTL.
#
# Key rotation is handled automatically via retry logic in Jwks::Decode which clears the cache
# on signature verification failures, allowing fresh keys to be fetched when providers rotate keys.
module OmniauthOpenidFederation
  module Jwks
    class Fetch
      # Fetch JWKS from provider with caching support
      #
      # @param jwks_uri [String] The JWKS URI to fetch from
      # @param entity_statement_keys [Hash, Array, nil] Entity statement keys for validating signed JWKS
      # @param cache_ttl [Integer, nil] Cache TTL in seconds (default: from configuration)
      #   - nil: Use configuration default. Signed expiry still applies.
      #   - positive integer: Cache expires after this many seconds
      # @param force_refresh [Boolean] Force refresh even if cached (default: false)
      # @return [Hash] JWKS hash with "keys" array
      # @raise [FetchError] If fetching fails
      def self.run(jwks_uri, entity_statement_keys: nil, cache_ttl: nil, force_refresh: false)
        scope = OmniauthOpenidFederation::Cache.key_for_jwks(jwks_uri, entity_jwks: entity_statement_keys)
        ProviderCache.new(scope, cache_ttl: cache_ttl).fetch(force_refresh: force_refresh) do
          fetch_with_expiry(jwks_uri, entity_statement_keys)
        end
      end

      def self.fetch_jwks(jwks_uri, entity_statement_keys)
        fetch_with_expiry(jwks_uri, entity_statement_keys).first
      end

      def self.fetch_with_expiry(jwks_uri, entity_statement_keys)
        # Rate limiting to prevent DoS
        unless RateLimiter.allow?(jwks_uri)
          raise FetchError, "Rate limit exceeded for JWKS fetching"
        end

        # Use HTTP client with retry logic and configurable SSL verification
        begin
          response = HttpClient.get(jwks_uri)
        rescue OmniauthOpenidFederation::NetworkError => e
          sanitized_uri = Utils.sanitize_uri(jwks_uri)
          OmniauthOpenidFederation::Logger.error("[Jwks::Fetch] Failed to fetch JWKS from #{sanitized_uri}: #{e.message}")
          raise FetchError, "Failed to fetch JWKS: #{e.message}", e.backtrace
        end

        unless response.status.success?
          sanitized_uri = Utils.sanitize_uri(jwks_uri)
          error_msg = "Failed to fetch JWKS: HTTP #{response.status}"
          OmniauthOpenidFederation::Logger.error("[Jwks::Fetch] #{error_msg} from #{sanitized_uri}")
          # If it's a key-related error (401, 403, 404), this might indicate key rotation
          if Constants::KEY_ROTATION_HTTP_CODES.include?(response.status.code)
            raise KeyRelatedError, error_msg
          else
            raise FetchError, error_msg
          end
        end

        if entity_statement_keys && Utils.valid_jwt_format?(response.body.to_s)
          jwks = Normalizer.to_jwks_hash(entity_statement_keys)
          payload, = ::JWT.decode(response.body.to_s, nil, true, {algorithms: ["RS256"], jwks: jwks})
          ProviderCache.signed(payload)
        else
          [ProviderCache.plain(response.parse(:json)), nil]
        end
      end
      private_class_method :fetch_with_expiry
    end
  end
end
