# frozen_string_literal: true

require "openssl"
require "base64"
require_relative "errors"
require_relative "constants"
require_relative "cache_adapter"

module OmniauthOpenidFederation
  # Optional RP private-key storage. Hosts may keep keys in file, ENV, or cache.
  class RelyingPartyKeyStore
    Record = Data.define(:signing_key, :encryption_key)

    def load
      raise NotImplementedError, "#{self.class}#load"
    end

    def store(signing_key:, encryption_key:)
      raise NotImplementedError, "#{self.class}#store"
    end

    def rotate
      signing_key = OpenSSL::PKey::RSA.new(Constants::MIN_RSA_KEY_BITS)
      encryption_key = OpenSSL::PKey::RSA.new(Constants::MIN_RSA_KEY_BITS)
      store(signing_key: signing_key, encryption_key: encryption_key)
      Record.new(signing_key: signing_key, encryption_key: encryption_key)
    end

    class EnvStore < RelyingPartyKeyStore
      def initialize(signing_env:, encryption_env: nil, base64: true)
        @signing_env = signing_env
        @encryption_env = encryption_env || signing_env
        @base64 = base64
      end

      def load
        Record.new(
          signing_key: decode(ENV.fetch(@signing_env)),
          encryption_key: decode(ENV.fetch(@encryption_env))
        )
      end

      def store(signing_key:, encryption_key:)
        raise ConfigurationError, "EnvStore is read-only; set #{@signing_env} / #{@encryption_env}"
      end

      private

      def decode(value)
        pem = @base64 ? Base64.decode64(value) : value
        OpenSSL::PKey::RSA.new(pem)
      end
    end

    # Cache-backed RP private keys.
    #
    # Default writes PEM strings through CacheAdapter with no confidentiality layer.
    # Shared or durable cache backends need host-provided `encrypt` / `decrypt`
    # callables, or a backend that already encrypts values at rest. Cipher choice
    # and key custody stay a host concern.
    class CacheStore < RelyingPartyKeyStore
      # @param cache_key_prefix [String] prefix for the signing and encryption pair
      # @param expires_in [Integer, nil] optional CacheAdapter TTL
      # @param encrypt [Proc, nil] transform PEM string before write (default: identity)
      # @param decrypt [Proc, nil] transform stored blob after read (default: identity)
      def initialize(cache_key_prefix:, expires_in: nil, encrypt: nil, decrypt: nil)
        @key = "#{cache_key_prefix}:pair"
        @expires_in = expires_in
        @encrypt = encrypt || ->(pem) { pem }
        @decrypt = decrypt || ->(blob) { blob }
      end

      def load
        pair = CacheAdapter.read(@key)
        unless pair.is_a?(Array) && pair.length == 2 && pair.all?
          raise ConfigurationError, "RP key pair missing or incomplete in cache"
        end

        Record.new(
          signing_key: OpenSSL::PKey::RSA.new(@decrypt.call(snapshot(pair.first))),
          encryption_key: OpenSSL::PKey::RSA.new(@decrypt.call(snapshot(pair.last)))
        )
      end

      def store(signing_key:, encryption_key:)
        signing = snapshot(@encrypt.call(signing_key.to_pem))
        encryption = snapshot(@encrypt.call(encryption_key.to_pem))
        raise ConfigurationError, "RP key transformation failed" unless signing && encryption

        write([signing, encryption])
        Record.new(signing_key: signing_key, encryption_key: encryption_key)
      end

      private

      # Hooks may reuse their output buffer or decode in place.
      def snapshot(blob)
        blob.is_a?(String) ? blob.dup : blob
      end

      def write(pair)
        result = CacheAdapter.write(@key, pair, expires_in: @expires_in)
        return if result
        return if result.nil? && CacheAdapter.read(@key) == pair

        raise ConfigurationError, "Could not persist RP key pair"
      end
    end
  end
end

require_relative "relying_party_key_store/file_store"
