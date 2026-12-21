# frozen_string_literal: true

require "json"
require "securerandom"
require_relative "../cache_adapter"
require_relative "../configuration"
require_relative "../errors"
require_relative "../utils"

module OmniauthOpenidFederation
  module Jwks
    class ProviderCache
      def self.signed(payload)
        unless signed_set?(payload)
          message = "Signed JWKS payload does not contain 'jwks' or 'keys' field"
          Logger.error("[SignedJWKS] #{message}")
          raise ValidationError, message
        end
        if payload.key?("exp") && !payload["exp"].is_a?(Numeric)
          raise ValidationError, "Invalid signed JWKS expiry"
        end
        [validate(payload.fetch("jwks", payload)), payload["exp"]]
      end

      def self.signed_set?(payload)
        payload.is_a?(Hash) && (payload.key?("jwks") || payload.key?("keys"))
      end
      private_class_method :signed_set?

      def self.plain(jwks)
        return Utils.to_indifferent_hash(jwks) if jwks.is_a?(Hash) && jwks["kty"] && !jwks.key?("keys")

        validate(jwks)
      end

      def self.validate(jwks)
        keys = jwks["keys"] if jwks.is_a?(Hash)
        unless keys.is_a?(Array) && keys.all?(Hash)
          raise ValidationError, "Expected a JWKS with an array of key objects"
        end
        Utils.to_indifferent_hash(jwks)
      end

      def self.invalidate(key)
        adapter = CacheAdapter.adapter
        synchronize(adapter) do
          adapter.delete(key)
          adapter.delete(result_key(key)) unless adapter.respond_to?(:write_jwks_if_current)
        end
      end

      def self.synchronize(adapter)
        return yield(false) unless adapter.respond_to?(:synchronize_jwks)

        adapter.synchronize_jwks { |locked| yield locked }
      end

      def self.result_key(key)
        "omniauth_openid_federation:provider_result:#{key}"
      end

      def initialize(scope, cache_key: nil, cache_ttl: nil)
        @scope = scope
        @key = cache_key || scope
        @adapter = CacheAdapter.adapter
        @atomic = @adapter.respond_to?(:write_jwks_if_current)
        @result_key = @atomic ? @key : self.class.result_key(@key)
        @ttl = cache_ttl || Configuration.config.cache_ttl
      end

      def fetch(force_refresh:, &block)
        return yield.first unless @adapter

        unless force_refresh
          cached = read
          return cached if cached
        end

        generation = register(force_refresh)
        jwks, expiry = refresh(&block)
        publish(jwks, expiry, generation)
        raise ValidationError, "Signed JWKS expired" if expiry && expiry <= Time.now.to_f

        jwks
      end

      private

      def register(force_refresh)
        generation = SecureRandom.hex(16)
        self.class.synchronize(@adapter) do |locked|
          @adapter.delete(@key) if force_refresh && !locked
          registered = @adapter.write(@key, generation, expires_in: @ttl)
        ensure
          @adapter.delete(@key) if force_refresh && locked && !registered
        end
        generation
      end

      def refresh
        yield
      rescue KeyRelatedError, KeyRelatedValidationError
        raise unless Configuration.config.rotate_on_errors

        Logger.warn("[JWKS] Retrying key fetch after rotation error")
        yield
      end

      def read
        entry = read_entry
        return unless entry.is_a?(Hash) && entry["scope"] == @scope
        return unless entry["generation"].is_a?(String)
        return unless fresh?(entry, Time.now.to_f)

        self.class.plain(JSON.parse(entry.fetch("json")))
      rescue JSON::ParserError, KeyError, TypeError, ValidationError
        nil
      end

      def read_entry(recheck: true)
        return @adapter.read(@key) if @atomic

        if @adapter.respond_to?(:read_jwks_pair)
          entry, generation = @adapter.read_jwks_pair(@result_key, @key)
        else
          entry = @adapter.read(@result_key)
          generation = @adapter.read(@key) if entry
        end
        return unless entry.is_a?(Hash) && generation.is_a?(String)
        return entry if entry["generation"] == generation

        # A concurrent publication may have completed between the two reads.
        read_entry(recheck: false) if recheck
      end

      def fresh?(entry, now)
        stored = entry["stored"]
        return false unless stored.is_a?(Numeric) && stored <= now
        return false if @ttl && now >= stored + @ttl

        expiry = entry.fetch("expiry")
        expiry.nil? || (expiry.is_a?(Numeric) && now < expiry)
      end

      def publish(jwks, expiry, generation)
        now = Time.now.to_f
        deadline = expiry
        deadline = now + @ttl if @ttl && (!expiry || now + @ttl < expiry)
        return if deadline && deadline <= now

        entry = {"scope" => @scope, "generation" => generation, "stored" => now,
                 "expiry" => deadline, "json" => JSON.generate(jwks)}
        commit(generation, entry, deadline && deadline - now)
      end

      def commit(generation, entry, remaining)
        if @atomic
          @adapter.write_jwks_if_current(@key, generation, entry, expires_in: remaining)
        else
          self.class.synchronize(@adapter) do
            @adapter.write(@result_key, entry, expires_in: remaining) if @adapter.read(@key) == generation
          end
        end
      end
    end
  end
end
