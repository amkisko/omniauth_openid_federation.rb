# frozen_string_literal: true

require "spec_helper"
require "timeout"
require_relative "../support/memory_adapter"

RSpec.describe OmniauthOpenidFederation::RelyingPartyKeyStore do
  let(:first) { OpenSSL::PKey::RSA.new(2048) }
  let(:second) { OpenSSL::PKey::RSA.new(2048) }
  let(:original) { {signing_key: first, encryption_key: second} }
  let(:replacement) { {signing_key: second, encryption_key: first} }

  def matches?(record, pair)
    pair.all? { |role, key| record.public_send(role).public_key.to_der == key.public_key.to_der }
  end

  describe OmniauthOpenidFederation::RelyingPartyKeyStore::FileStore do
    let(:directory) { File.realpath(Dir.mktmpdir) }

    let(:signing) { File.join(directory, "signing.pem") }
    let(:encryption) { File.join(directory, "encryption.pem") }

    after { FileUtils.remove_entry(directory) }

    def files
      described_class.new(signing_path: signing, encryption_path: encryption)
    end

    def after_rename(target, &action)
      allow(File).to receive(:rename).and_wrap_original do |rename, source, destination|
        rename.call(source, destination).tap { action.call if destination == target }
      end
    end

    def reject_second_rename
      allow(File).to receive(:rename).and_wrap_original do |rename, source, destination|
        raise Errno::EIO if destination == encryption

        rename.call(source, destination)
      end
    end

    it "can read and store from a frozen configuration" do
      store = files.freeze
      store.store(**original)
      expect(matches?(store.load, original)).to be(true)
    end

    it "restores both PEM destinations on a rejected second replacement" do
      files.store(**original)
      reject_second_rename
      expect { files.store(**replacement) }.to raise_error(Errno::EIO)
      expect(File.binread(signing) == first.to_pem).to be(true)
      expect(matches?(files.load, original)).to be(true)
    end

    it "leaves no half-pair on a rejected first publication" do
      reject_second_rename
      expect { files.store(**original) }.to raise_error(Errno::EIO)
      expect(File.exist?(signing)).to be(false)
      expect(File.exist?(encryption)).to be(false)
    end

    %i[signing encryption].each do |cut|
      it "recovers the committed pair after process exit following the #{cut} rename" do
        skip "requires fork" unless Process.respond_to?(:fork)
        files.store(**original)
        target = (cut == :signing) ? signing : encryption
        parent = Process.pid
        after_rename(target) { Process.exit!(73) if Process.pid != parent }
        child = fork do
          files.store(**replacement)
          Process.exit!(1)
        end
        expect(Process.wait2(child).last.exitstatus).to eq(73)
        committed = (cut == :signing) ? original : replacement
        expect(matches?(files.load, committed)).to be(true)
        files.store(**original)
        expect(matches?(files.load, original)).to be(true)
      end
    end

    [true, false].each do |shared|
      it "cleans up an interrupted stage when reopening shared=#{shared}" do
        skip "requires fork" unless Process.respond_to?(:fork)
        store = shared ? described_class.new(signing_path: signing) : files
        store.store(**original.merge(encryption_key: shared ? first : second))
        parent = Process.pid
        allow(File).to receive(:rename).and_wrap_original do |rename, source, destination|
          Process.exit!(73) if Process.pid != parent && destination == signing

          rename.call(source, destination)
        end
        child = fork do
          store.store(**replacement.merge(encryption_key: shared ? second : first))
          Process.exit!(1)
        end
        expect(Process.wait2(child).last.exitstatus).to eq(73)
        expect(store.load.signing_key.n == first.n).to be(true)
        expect(Dir.children(directory).sort).to eq(shared ? %w[signing.pem] : %w[encryption.pem signing.pem])
      end
    end

    it "retries interrupted rollback on the next load without exposing a partial update" do
      files.store(**original)
      fail_restore = false
      allow(File).to receive(:rename).and_wrap_original do |rename, source, destination|
        if destination == encryption
          fail_restore = true
          raise Errno::EIO
        elsif destination == signing && fail_restore
          fail_restore = false
          raise Errno::EIO
        end
        rename.call(source, destination)
      end
      expect { files.store(**replacement) }.to raise_error(Errno::EIO)
      expect(matches?(files.load, original)).to be(true)
    end

    # rubocop:disable ThreadSafety/NewThread -- exercise separate file descriptors during a paused rename
    it "prevents an overlapping reader from observing half a rotation" do
      files.store(**original)
      published = Queue.new
      release = Queue.new
      after_rename(signing) do
        published << true
        release.pop
      end
      writer = Thread.new { files.store(**replacement) }
      Timeout.timeout(10) do
        published.pop
        reader = Thread.new { files.load }
        reader.join(0.2)
        release << true
        writer.value
        expect(matches?(reader.value, replacement)).to be(true)
      end
    ensure
      release&.close
      writer&.join
    end
    # rubocop:enable ThreadSafety/NewThread
  end

  describe OmniauthOpenidFederation::RelyingPartyKeyStore::CacheStore do
    include MemoryAdapter

    let(:cache) { {} }
    let(:adapter) { memory_adapter(cache) }
    let(:store) { described_class.new(cache_key_prefix: "local", expires_in: 30) }

    before { OmniauthOpenidFederation::CacheAdapter.adapter = adapter }
    after { OmniauthOpenidFederation::CacheAdapter.reset! }

    it "exposes only the old or the new pair at every adapter write boundary" do
      store.store(**original)
      observations = []
      allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
        write.call(*args, **options).tap do
          snapshot = store.load
          observations << [matches?(snapshot, original), matches?(snapshot, replacement)]
        end
      end
      store.store(**replacement)
      expect(observations).to eq([[false, true]])
    end

    it "reads one generation even if the next pair commits during a read" do
      store.store(**original)
      rotate = true
      allow(adapter).to receive(:read).and_wrap_original do |read, name|
        read.call(name).tap do
          if rotate
            rotate = false
            store.store(**replacement)
          end
        end
      end
      expect(matches?(store.load, original)).to be(true)
      expect(matches?(store.load, replacement)).to be(true)
    end

    it "leaves a whole newer generation after a competing writer commits last" do
      store.store(**original)
      competing = true
      allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
        write.call(*args, **options).tap do
          if competing
            competing = false
            store.store(**original)
          end
        end
      end
      store.store(**replacement)
      expect(matches?(store.load, original)).to be(true)
    end

    it "snapshots independently when the encoder reuses its output string" do
      buffer = +""
      sealed = described_class.new(
        cache_key_prefix: "local",
        encrypt: ->(pem) { buffer.replace(Base64.strict_encode64(pem)) },
        decrypt: ->(blob) { Base64.strict_decode64(blob) }
      )
      sealed.store(**original)
      expect(matches?(sealed.load, original)).to be(true)
    end

    it "keeps sealed values intact across in-place decoding in a reference cache" do
      sealed = described_class.new(
        cache_key_prefix: "local",
        encrypt: ->(pem) { Base64.strict_encode64(pem) },
        decrypt: ->(blob) { blob.replace(Base64.strict_decode64(blob)) }
      )
      sealed.store(**original)
      expect(matches?(sealed.load, original)).to be(true)
      expect(matches?(sealed.load, original)).to be(true)
    end

    it "allows a lost reply after commit without rolling back a whole record" do
      store.store(**original)
      allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
        write.call(*args, **options)
        raise Timeout::Error
      end
      expect { store.store(**replacement) }.to raise_error(Timeout::Error)
      expect(matches?(store.load, replacement)).to be(true)
    end

    it "never resurrects earlier split entries after eviction" do
      cache["local:signing_pem"] = first.to_pem
      cache["local:encryption_pem"] = second.to_pem
      expect { store.load }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
      store.store(**replacement)
      expect(matches?(store.load, replacement)).to be(true)
      cache.delete("local:pair")
      expect { store.load }.to raise_error(OmniauthOpenidFederation::ConfigurationError)
    end
  end
end
