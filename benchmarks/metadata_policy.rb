# frozen_string_literal: true

require_relative "pressure_meter"
require_relative "../lib/omniauth_openid_federation/federation/metadata_policy_merger"

module MetadataPolicyBenchmark
  extend PressureMeter

  STAGES = %i[merge_ns apply_ns].freeze

  LIMITS = File.join(__dir__, "metadata_policy_limits.json")
  MERGER = OmniauthOpenidFederation::Federation::MetadataPolicyMerger
  CHAIN = Array.new(4) do |index|
    rules = {
      "scopes_supported" => {"subset_of" => ["openid", "email", "extra-#{index}"], "essential" => true},
      "claims_supported" => {"add" => ["claim-#{index}"]},
      "display_values_supported" => {"superset_of" => ["page"]},
      "issuer" => {"value" => "https://providerabc.71bcf42a"}
    }
    {"is_subordinate_statement" => true, "metadata_policy" => {"openid_provider" => rules}}
  end
  INPUT = {openid_provider: {scopes_supported: ["openid"], claims_supported: ["sub"], display_values_supported: ["page"]}}
  EXPECTED = INPUT[:openid_provider].merge(issuer: "https://providerabc.71bcf42a",
    claims_supported: %w[sub claim-3 claim-2 claim-1 claim-0])

  def self.exercise(stages)
    merger = MERGER.new(trust_chain: CHAIN)
    first = clock
    merger.merge_policies
    middle = clock
    result = merger.apply_policies(INPUT)
    last = clock
    stages[:merge_ns] << middle - first
    stages[:apply_ns] << last - middle
    raise "wrong policy result" unless result.fetch(:openid_provider) == EXPECTED
  end
end

MetadataPolicyBenchmark.run if __FILE__ == $PROGRAM_NAME
