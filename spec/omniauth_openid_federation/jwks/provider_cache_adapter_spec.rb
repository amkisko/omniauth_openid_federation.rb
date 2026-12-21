# frozen_string_literal: true

require "spec_helper"
require "active_support/cache"
require_relative "../../support/shared_contexts/provider_refresh"

RSpec.describe OmniauthOpenidFederation::Jwks::ProviderCache do
  let(:scope) { OmniauthOpenidFederation::Cache.key_for_jwks("https://keys.7c3e9a1b/set") }

  after { OmniauthOpenidFederation::CacheAdapter.reset! }

  def connect(directory)
    cache = ActiveSupport::Cache::FileStore.new(directory)
    OmniauthOpenidFederation::CacheAdapter.adapter =
      OmniauthOpenidFederation::CacheAdapter::RailsCacheAdapter.new(cache)
    described_class.new(scope)
  end

  def cached_keys(name)
    [{"keys" => [{"kid" => name}]}, nil]
  end

  it "keeps a refresh from another process when the first request resumes" do
    skip "requires fork" unless Process.respond_to?(:fork)
    Dir.mktmpdir do |directory|
      earlier = connect(directory)
      earlier.fetch(force_refresh: false) do
        child = fork do
          connect(directory).fetch(force_refresh: true) { cached_keys("winner") }
          Process.exit!(0)
        end
        expect(Process.wait2(child).last.exitstatus).to eq(0)
        cached_keys("late")
      end
      result = connect(directory).fetch(force_refresh: false) { cached_keys("miss") }
      expect(result.fetch("keys")).to eq([{"kid" => "winner"}])
    end
  end

  it "replaces the registration without an extra delete on a locked file cache" do
    Dir.mktmpdir do |directory|
      cache = connect(directory)
      cache.fetch(force_refresh: false) { cached_keys("first") }
      deletions = []
      listener = ->(name, *) { deletions << name }
      ActiveSupport::Notifications.subscribed(listener, "cache_delete.active_support") do
        cache.fetch(force_refresh: true) { cached_keys("new") }
      end
      expect(deletions).to be_empty
      expect(cache.fetch(force_refresh: false) { cached_keys("miss") }).to eq(cached_keys("new").first)
    end
  end

  it "invalidates the previous result if the locked store refuses a replacement" do
    Dir.mktmpdir do |directory|
      connect(directory).fetch(force_refresh: false) { cached_keys("first") }
      store = ActiveSupport::Cache::FileStore.new(directory)
      OmniauthOpenidFederation::CacheAdapter.adapter =
        OmniauthOpenidFederation::CacheAdapter::RailsCacheAdapter.new(store)
      allow(store).to receive(:write).and_return(false)
      described_class.new(scope).fetch(force_refresh: true) { cached_keys("new") }
      expect(connect(directory).fetch(force_refresh: false) { cached_keys("fresh") }).to eq(cached_keys("fresh").first)
    end
  end

  it "releases the directory if a timeout interrupts lock acquisition" do
    Dir.mktmpdir do |directory|
      cache = connect(directory)
      handle = File.open(directory)
      allow(File).to receive(:open).and_call_original
      allow(File).to receive(:open).with(directory).and_return(handle)
      allow(handle).to receive(:flock).and_wrap_original do |lock, mode|
        lock.call(mode)
        raise Timeout::Error
      end
      expect { cache.fetch(force_refresh: true) { cached_keys("lost") } }.to raise_error(Timeout::Error)
      expect(handle).to be_closed
    ensure
      handle&.close
    end
  end

  it "retains portable cache behavior when directory locking is unavailable" do
    Dir.mktmpdir do |directory|
      cache = connect(directory)
      allow(File).to receive(:open).and_call_original
      allow(File).to receive(:open).with(directory).and_raise(Errno::EACCES)
      cache.fetch(force_refresh: true) { cached_keys("fresh") }
      expect(cache.fetch(force_refresh: false) { cached_keys("miss") }).to eq(cached_keys("fresh").first)
    end
  end

  context "with overlapping adapter calls" do
    include_context "controlled provider refresh"

    it "keeps the original adapter for the lifetime of a refresh" do
      old = start
      OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter({})
      start(force_refresh: true).resume(response("separate"))
      old.resume(response("original"))
      expect(fetch).to eq("separate")
      OmniauthOpenidFederation::CacheAdapter.adapter = adapter
      expect(fetch).to eq("original")
    end

    it "does not reuse the previous response when a force refresh cannot be cached" do
      start.resume(response("old"))
      allow(adapter).to receive(:write).and_return(false)
      expect(start(force_refresh: true).resume(response("new"))).to eq("new")
      expect(start.resume(response("uncached"))).to eq("uncached")
    end

    it "does not invalidate the winner after a delayed nil acknowledgement" do
      pause = true
      allow(adapter).to receive(:write).and_wrap_original do |write, *args, **options|
        write.call(*args, **options)
        if pause
          pause = false
          Fiber.yield(:stored)
        end
        nil
      end
      earlier = Fiber.new { fetch(force_refresh: true) }
      expect(earlier.resume).to eq(:stored)
      start(force_refresh: true).resume(response("winner"))
      expect(earlier.resume).to eq(:waiting)
      earlier.resume(response("late"))
      expect(result_after_write).to eq("winner")
    end

    def pause_next_write
      pause = true
      %i[write write_jwks_if_current].each do |method|
        next unless adapter.respond_to?(method)

        allow(adapter).to receive(method).and_wrap_original do |write, *args, **options|
          if pause
            pause = false
            Fiber.yield(:writing)
          end
          write.call(*args, **options)
        end
      end
    end

    def overlap_write
      old = start
      pause_next_write
      expect(old.resume(response("old"))).to eq(:writing)
      start(force_refresh: true).resume(response("new"))
      old.resume
      result_after_write
    end

    def result_after_write
      reader = Fiber.new { fetch }
      result = reader.resume
      result = reader.resume(response("refetched")) if reader.alive?
      result
    end

    it "never serves a late result if another worker refreshes during the cache write" do
      expect(%w[new refetched]).to include(overlap_write)
    end

    it "preserves the winning response without refetching on an atomic adapter" do
      storage = data
      adapter.define_singleton_method(:write_jwks_if_current) do |slot, expected, value, expires_in:|
        storage[slot] = value if storage[slot] == expected
      end
      expect(overlap_write).to eq("new")
      expect(endpoint).to have_been_requested.twice
    end

    it "does not assume the bulk API of an unrelated custom adapter" do
      adapter.define_singleton_method(:read_multi) { |_names| raise "incompatible bulk API" }
      start.resume(response("single"))
      expect(fetch).to eq("single")
    end

    it "uses one store operation per Rails hit while still checking ownership" do
      memory = ActiveSupport::Cache::MemoryStore.new
      OmniauthOpenidFederation::CacheAdapter.adapter =
        OmniauthOpenidFederation::CacheAdapter::RailsCacheAdapter.new(memory)
      start.resume(response("first"))
      operations = []
      listener = ->(name, *) { operations << name }
      ActiveSupport::Notifications.subscribed(listener, /cache_read(_multi)?\.active_support/) do
        expect(fetch).to eq("first")
      end
      expect(operations.length).to eq(1)
      old = start(force_refresh: true)
      start(force_refresh: true).resume(response("winner"))
      old.resume(response("late"))
      expect(fetch).to eq("winner")
    end

    it "bounds retained cache entries under repeated manual rotation" do
      8.times { |i| start(force_refresh: true).resume(response(i.to_s)) }
      expect(fetch).to eq("7")
      expect(data.size).to be <= 3
    end
  end
end
