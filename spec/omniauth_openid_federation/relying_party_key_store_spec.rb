# frozen_string_literal: true

require "spec_helper"
require "base64"
require_relative "../support/memory_adapter"

RSpec.describe OmniauthOpenidFederation::RelyingPartyKeyStore do
  let(:signing_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:encryption_key) { OpenSSL::PKey::RSA.new(2048) }

  describe OmniauthOpenidFederation::RelyingPartyKeyStore::FileStore do
    it "returns the persisted key for both roles after a shared-file rotation" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "shared.pem")
        store = described_class.new(signing_path: path)
        rotated = store.rotate
        loaded = store.load
        expect(loaded.signing_key.public_key.to_der == rotated.signing_key.public_key.to_der).to be(true)
        expect(loaded.encryption_key.public_key.to_der == rotated.encryption_key.public_key.to_der).to be(true)
        expect(File.stat(path).mode & 0o777).to eq(0o600)
      end
    end

    it "rejects distinct keys for one destination without changing it" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "key.pem")
        store = described_class.new(signing_path: path, encryption_path: File.join(dir, ".", "key.pem"))
        store.store(signing_key: signing_key, encryption_key: signing_key)
        expect {
          store.store(signing_key: signing_key, encryption_key: encryption_key)
        }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
        expect(store.load.signing_key.public_key.to_der == signing_key.public_key.to_der).to be(true)
      end
    end

    it "preserves the first file when the second directory is unavailable" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "key.pem")
        File.write(path, "previous")
        store = described_class.new(signing_path: path, encryption_path: File.join(dir, "missing", "key.pem"))
        expect {
          store.store(signing_key: signing_key, encryption_key: encryption_key)
        }.to raise_error(Errno::ENOENT)
        expect(File.read(path) == "previous").to be(true)
      end
    end

    it "leaves the first key intact when the other destination is a directory" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "current.pem")
        File.write(path, "previous")
        store = described_class.new(signing_path: path, encryption_path: dir)
        expect {
          store.store(signing_key: signing_key, encryption_key: encryption_key)
        }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
        expect(File.read(path) == "previous").to be(true)
      end
    end

    it "does not split existing hard-linked destinations" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "current.pem")
        other = File.join(dir, "other.pem")
        File.write(path, "previous")
        File.link(path, other)
        store = described_class.new(signing_path: path, encryption_path: other)
        expect {
          store.store(signing_key: signing_key, encryption_key: encryption_key)
        }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
        expect(File.identical?(path, other)).to be(true)
        expect(File.read(path) == "previous").to be(true)
      end
    end

    it "stores and loads PEM files" do
      Dir.mktmpdir do |dir|
        store = described_class.new(
          signing_path: File.join(dir, "sig.pem"),
          encryption_path: File.join(dir, "enc.pem")
        )
        store.store(signing_key: signing_key, encryption_key: encryption_key)
        loaded = store.load
        expect(loaded.signing_key.to_pem).to eq(signing_key.to_pem)
        expect(loaded.encryption_key.to_pem).to eq(encryption_key.to_pem)
      end
    end
  end

  describe OmniauthOpenidFederation::RelyingPartyKeyStore::CacheStore do
    include MemoryAdapter

    after { OmniauthOpenidFederation::CacheAdapter.reset! }

    it "keeps both previous keys when preparing the second value fails" do
      cache = {}
      OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter(cache)
      previous = described_class.new(cache_key_prefix: "local")
      previous.store(signing_key: signing_key, encryption_key: encryption_key)
      snapshot = cache.dup
      calls = 0
      transform = lambda do |pem|
        calls += 1
        raise "unavailable" if calls == 2

        pem
      end
      store = described_class.new(cache_key_prefix: "local", encrypt: transform)
      expect {
        store.store(signing_key: encryption_key, encryption_key: signing_key)
      }.to raise_error(RuntimeError, "unavailable")
      expect(cache == snapshot).to be(true)
    end

    it "does not publish either value when a transform returns nil" do
      cache = {}
      OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter(cache)
      store = described_class.new(cache_key_prefix: "local", encrypt: ->(_) {})
      expect {
        store.store(signing_key: signing_key, encryption_key: encryption_key)
      }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
      expect(cache.empty?).to be(true)
    end

    [false, nil].each do |result|
      it "reports an unpersisted write when the adapter returns #{result.inspect}" do
        adapter = memory_adapter({})
        allow(adapter).to receive(:write).and_return(result)
        OmniauthOpenidFederation::CacheAdapter.adapter = adapter
        store = described_class.new(cache_key_prefix: "local")
        expect {
          store.store(signing_key: signing_key, encryption_key: encryption_key)
        }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
      end
    end

    it "supports adapters that store the value but return nil" do
      cache = {}
      adapter = memory_adapter(cache)
      allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
        write.call(*args, **options)
        nil
      end
      OmniauthOpenidFederation::CacheAdapter.adapter = adapter
      store = described_class.new(cache_key_prefix: "rp-keys-test")
      store.store(signing_key: signing_key, encryption_key: encryption_key)
      loaded = store.load
      expect(loaded.signing_key.to_pem).to eq(signing_key.to_pem)
      expect(loaded.encryption_key.to_pem).to eq(encryption_key.to_pem)
      expect(cache.fetch("rp-keys-test:pair").all? { |blob| blob.include?("BEGIN") }).to be(true)
    end

    it "applies encrypt before write and decrypt after read" do
      cache = {}
      OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter(cache)
      store = described_class.new(
        cache_key_prefix: "rp-keys-sealed",
        encrypt: ->(pem) { Base64.strict_encode64(pem) },
        decrypt: ->(blob) { Base64.strict_decode64(blob) }
      )
      store.store(signing_key: signing_key, encryption_key: encryption_key)

      aggregate_failures do
        expect(cache.fetch("rp-keys-sealed:pair").none? { |blob| blob.include?("BEGIN") }).to be(true)
        loaded = store.load
        expect(loaded.signing_key.to_pem).to eq(signing_key.to_pem)
        expect(loaded.encryption_key.to_pem).to eq(encryption_key.to_pem)
      end
    end
  end
end
