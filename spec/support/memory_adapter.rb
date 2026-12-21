# frozen_string_literal: true

# Reference semantics and no eviction, to exercise caller-owned expiry.
module MemoryAdapter
  def memory_adapter(cache)
    Class.new do
      def initialize(store)
        @store = store
      end

      def fetch(key, expires_in: nil)
        return @store[key] if @store.key?(key)
        @store[key] = yield
      end

      def read(key)
        @store[key]
      end

      def write(key, value, expires_in: nil)
        @store[key] = value
      end

      def delete(key)
        @store.delete(key)
      end
    end.new(cache)
  end
end
