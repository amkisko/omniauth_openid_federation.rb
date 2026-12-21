# frozen_string_literal: true

require "polyrun/property"
require "active_support"
require "active_support/testing/time_helpers"
require_relative "../../lib/omniauth_openid_federation"
require_relative "../support/memory_adapter"

class RateLimitWindow
  include ActiveSupport::Testing::TimeHelpers
  include MemoryAdapter

  KEY = "https://provider.7c3e9a1b/keys"
  LIMIT = 3
  WINDOW = 5

  def initialize
    @store = {}
    @adapter = memory_adapter(@store)
    OmniauthOpenidFederation::CacheAdapter.adapter = @adapter
    travel_to(Time.utc(2026, 1, 1))
  end

  def request
    OmniauthOpenidFederation::RateLimiter.allow?(KEY, max_requests: LIMIT, window: WINDOW)
  end

  def advance(seconds)
    travel(seconds)
    nil
  end

  def reset
    OmniauthOpenidFederation::RateLimiter.reset!(KEY)
    nil
  end

  # Measure available requests through the public API without consuming the next command's quota.
  def remaining
    OmniauthOpenidFederation::CacheAdapter.adapter = memory_adapter(@store.transform_values(&:dup))
    (0..LIMIT).find { !request } || LIMIT + 1
  ensure
    OmniauthOpenidFederation::CacheAdapter.adapter = @adapter
  end

  def close
    travel_back
    OmniauthOpenidFederation::CacheAdapter.reset!
  end
end

property = Polyrun::Property
property.machine(:rate_window, initial: -> { [] }, subject: -> { RateLimitWindow.new },
  observe: ->(window) { window.remaining }, cleanup: ->(window) { window.close }) do |machine|
  limit = RateLimitWindow::LIMIT
  nothing = property.constant(nil)
  machine.command(:request, args: nothing, weight: 4, guard: ->(timers) { timers.size < limit },
    predict: ->(timers, _) { [timers + [RateLimitWindow::WINDOW], true] },
    apply: ->(window, _) { window.request })
  machine.command(:throttle, args: nothing, reject: true, guard: ->(timers) { timers.size == limit },
    predict: ->(timers, _) { [timers, false] }, apply: ->(window, _) { window.request })
  machine.command(:advance, args: property.integer(min: 1, max: RateLimitWindow::WINDOW), weight: 2,
    predict: ->(timers, seconds) { [timers.map { |timer| timer - seconds }.select(&:positive?), nil] },
    apply: ->(window, seconds) { window.advance(seconds) })
  machine.command(:reset, args: nothing, predict: ->(*) { [[], nil] }, apply: ->(window, _) { window.reset })
  machine.invariant(:remaining_quota) { |timers, remaining| remaining == limit - timers.size }
end
