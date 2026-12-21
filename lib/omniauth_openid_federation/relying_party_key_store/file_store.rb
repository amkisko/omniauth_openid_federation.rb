# frozen_string_literal: true

require "digest"

module OmniauthOpenidFederation
  class RelyingPartyKeyStore
    class FileStore < RelyingPartyKeyStore
      def initialize(signing_path:, encryption_path: nil)
        @signing_path = signing_path
        @encryption_path = encryption_path || signing_path
      end

      def load
        first, second = pair.read
        signing = OpenSSL::PKey::RSA.new(first)
        encryption = second ? OpenSSL::PKey::RSA.new(second) : signing
        Record.new(signing_key: signing, encryption_key: encryption)
      end

      def rotate
        return super unless pair.shared?

        key = OpenSSL::PKey::RSA.new(Constants::MIN_RSA_KEY_BITS)
        store(signing_key: key, encryption_key: key)
      end

      def store(signing_key:, encryption_key:)
        pair.write(signing_key.to_pem, encryption_key.to_pem)
        Record.new(signing_key: signing_key, encryption_key: encryption_key)
      end

      private

      def pair
        signing = resolve(@signing_path)
        encryption = resolve(@encryption_path)
        current = @pair
        return current if current&.matches?(signing, encryption)

        Pair.new(signing, encryption).tap { |pair| @pair = pair unless frozen? }
      end

      def resolve(path)
        File.realpath(path)
      rescue Errno::ENOENT
        File.realdirpath(path)
      end

      class Pair
        def initialize(signing, encryption)
          @signing = signing
          @encryption = encryption
          @directory = File.dirname(signing)
          name = ".rp-#{Digest::SHA256.hexdigest([signing, encryption].join("\0"))}"
          @pending = File.join(File.dirname(encryption), "#{name}.pending")
          @stage = File.join(@directory, "#{name}.stage")
          @backup = File.join(@directory, "#{name}.previous")
        end

        def matches?(signing, encryption)
          @signing == signing && @encryption == encryption
        end

        def shared?
          @signing == @encryption
        end

        def read
          lock(File::LOCK_SH) do |directory|
            if interrupted?
              acquire(directory, File::LOCK_EX)
              recover
            end
            [File.binread(@signing), shared? ? nil : File.binread(@encryption)]
          end
        end

        def write(first, second)
          lock(File::LOCK_EX) do
            recover
            validate_target(@signing)
            validate_target(@encryption) unless shared?
            begin
              commit(first, second)
            ensure
              recover
            end
          end
        end

        private

        def interrupted?
          shared? ? File.exist?(@stage) : File.exist?(@backup) || File.exist?(@pending)
        end

        def validate_target(path)
          stat = File.stat(path)
          raise ConfigurationError, "Expected a regular key file without hard links" unless stat.file? && stat.nlink == 1
        rescue Errno::ENOENT
          nil
        end

        def commit(first, second)
          if shared?
            raise ConfigurationError, "Distinct keys require separate files" unless first == second

            return replace(@signing, first)
          end

          File.open(@pending, "wbx", 0o600) { |file| file.write(second) }
          previous = File.exist?(@signing) ? "1" + File.binread(@signing) : "0"
          replace(@backup, previous)
          replace(@signing, first)
          File.rename(@pending, @encryption)
        end

        def replace(path, bytes)
          File.open(@stage, "wbx", 0o600) { |file| file.write(bytes) }
          File.rename(@stage, path)
        end

        # The encryption rename consumes the pending file and commits both roles.
        def recover
          File.unlink(@stage) if File.exist?(@stage)
          return if shared?

          if File.exist?(@pending)
            restore if File.exist?(@backup)
            File.unlink(@pending)
          end
          File.unlink(@backup) if File.exist?(@backup)
        end

        def restore
          previous = File.binread(@backup)
          if previous == "0"
            File.unlink(@signing) if File.exist?(@signing)
          elsif previous.start_with?("1")
            replace(@signing, previous.byteslice(1..))
          else
            raise ConfigurationError, "Invalid RP key recovery record"
          end
        end

        def lock(mode)
          File.open(@directory) do |directory|
            acquire(directory, mode)
            yield directory
          end
        end

        def acquire(directory, mode)
          raise ConfigurationError, "RP key directory lock unavailable" unless directory.flock(mode)
        end
      end
      private_constant :Pair
    end
  end
end
