# frozen_string_literal: true

require "spec_helper"
require "active_support/cache"
require "socket"
require "delegate"

RSpec.describe OmniauthOpenidFederation::Jwks::Fetch do
  let(:uri) { "https://keys.7c3e9a1b/set" }
  let(:directory) { Dir.mktmpdir }
  let(:store) { ActiveSupport::Cache::FileStore.new(directory) }

  before do
    skip "requires fork" unless Process.respond_to?(:fork)
    OmniauthOpenidFederation::Configuration.reset!
    connect(store)
  end

  after do
    FileUtils.remove_entry(directory)
    OmniauthOpenidFederation::CacheAdapter.reset!
    OmniauthOpenidFederation::Configuration.reset!
  end

  def connect(cache)
    OmniauthOpenidFederation::CacheAdapter.adapter =
      OmniauthOpenidFederation::CacheAdapter::RailsCacheAdapter.new(cache)
  end

  def fetch(force: false, **options)
    described_class.run(uri, force_refresh: force, **options).fetch("keys").first.fetch("kid")
  end

  def response(name)
    {body: JSON.generate(keys: [{kid: name}])}
  end

  def pause_writer(socket)
    socket.puts("ready")
    raise "no release" unless socket.wait_readable(5) && socket.gets
  end

  def evict_and_stop(socket)
    allow(Time).to receive(:now).and_return(Time.current + 120)
    allow(File).to receive(:delete).and_wrap_original do |delete, *paths|
      pause_writer(socket)
      delete.call(*paths)
      Process.exit!(0)
    end
    fetch
  end

  def register_after_pause(socket)
    pending = true
    allow(File).to receive(:rename).and_wrap_original do |rename, *paths|
      pause_writer(socket) if pending
      pending = false
      rename.call(*paths)
    end
    stub_request(:get, uri).to_return(response("late"))
    fetch(cache_ttl: 0)
  end

  def publish_after_pause(socket, cache)
    stub_request(:get, uri).to_return do
      allow(cache).to receive(:write).and_wrap_original do |write, *args, **options|
        pause_writer(socket)
        write.call(*args, **options)
      end
      response("late")
    end
    fetch(force: true)
  end

  def delayed_writer(socket, stage)
    cache = ActiveSupport::Cache::FileStore.new(directory)
    connect(cache)
    result = case stage
    when :expiry then evict_and_stop(socket)
    when :registration then register_after_pause(socket)
    when :publication then publish_after_pause(socket, cache)
    end
    Process.exit!((result == "late") ? 0 : 1)
  rescue => error
    socket.puts(error.class.name)
    Process.exit!(1)
  end

  def release_writer(parent)
    expect(parent.wait_readable(5) && parent.gets).to eq("ready\n")
    # Release the pending writer at the latest point allowed by the filesystem.
    independent = File.open(directory) { |handle| handle.flock(File::LOCK_EX | File::LOCK_NB) }
    parent.puts("release") unless independent
    yield
    parent.puts("release") if independent
  end

  def overlap(stage, &operation)
    parent, child = UNIXSocket.pair
    writer = fork do
      parent.close
      delayed_writer(child, stage)
    end
    child.close
    release_writer(parent, &operation)
  ensure
    parent.close_write
    status = Process.wait2(writer).last
    failure = parent.read
    parent.close
    expect([status.exitstatus, failure]).to eq([0, ""])
  end

  it "allows a registration and cache deletion to finish without losing the target directory" do
    stub_request(:get, uri).to_return(response("first"))
    expect(fetch).to eq("first")
    overlap(:registration) { OmniauthOpenidFederation::Cache.delete_jwks(uri) }
    stub_request(:get, uri).to_return(response("fresh"))
    expect(fetch).to eq("fresh")
  end

  it "needs no repair request after three overlapping pairs of publications" do
    3.times do
      stub_request(:get, uri).to_return(response("latest"))
      overlap(:publication) { expect(fetch(force: true)).to eq("latest") }
      expect(fetch).to eq("latest")
    end
    expect(a_request(:get, uri)).to have_been_made.times(3)
  end

  it "retains a new result when a reader stops just after evicting an expired file" do
    stub_request(:get, uri).to_return(response("first"))
    described_class.run(uri, cache_ttl: 30)
    stub_request(:get, uri).to_return(response("latest"), response("repair"))
    overlap(:expiry) { expect(fetch(force: true)).to eq("latest") }
    expect(fetch).to eq("latest")
  end

  it "allows a second shared reader while a cache hit is in progress" do
    stub_request(:get, uri).to_return(response("first"))
    expect(fetch).to eq("first")
    allow(store).to receive(:read_multi).and_wrap_original do |read, *keys|
      available = File.open(directory) { |handle| handle.flock(File::LOCK_SH | File::LOCK_NB) }
      expect(available).to be_truthy
      read.call(*keys)
    end
    expect(fetch).to eq("first")
  end

  it "reuses a completed refresh when an unlocked grouped read straddles the publication" do
    connect(SimpleDelegator.new(store))
    stub_request(:get, uri).to_return(response("first"))
    expect(fetch).to eq("first")
    pause = true
    allow(store).to receive(:read_multi).and_wrap_original do |read, result, marker|
      next read.call(result, marker) unless pause

      pause = false
      earlier = store.read(result)
      writer = fork do
        connect(ActiveSupport::Cache::FileStore.new(directory))
        stub_request(:get, uri).to_return(response("latest"))
        Process.exit!((fetch(force: true) == "latest") ? 0 : 1)
      end
      expect(Process.wait2(writer).last.exitstatus).to eq(0)
      {result => earlier, marker => store.read(marker)}
    end
    expect(fetch).to eq("latest")
    expect(a_request(:get, uri)).to have_been_made.once
  end
end
