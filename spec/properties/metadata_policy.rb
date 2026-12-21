# frozen_string_literal: true

require "polyrun/property"
require_relative "../../lib/omniauth_openid_federation/federation/metadata_policy_merger"

property = Polyrun::Property
scopes = %w[openid profile email address phone]
list = property.array(of: property.elements(scopes), min: 0, max: 8)
input = property.tuple(list, property.array(of: list, min: 2, max: 6))
examples = [
  [%w[email email phone], [%w[email phone], %w[email address], %w[email]]],
  [%w[openid], [%w[openid], [], %w[openid]]]
]

property.check(:metadata_policy, input: input, examples: examples) do |(requested, limits), check|
  chain = limits.map do |allowed|
    rules = {
      scope: {subset_of: allowed},
      supported: {add: allowed},
      choice: {one_of: ["common", *allowed]},
      enabled: {value: false}
    }
    {is_subordinate_statement: true, metadata_policy: {openid_relying_party: rules}}
  end
  policy = OmniauthOpenidFederation::Federation::MetadataPolicyMerger.new(trust_chain: chain)
  common = scopes.select { |scope| limits.all? { |allowed| allowed.include?(scope) } }
  combined = scopes.select { |scope| limits.any? { |allowed| allowed.include?(scope) } }
  metadata = {openid_relying_party: {scope: requested.join(" "), choice: "common"}}

  result = policy.merge_and_apply(metadata)
  fields = result.fetch(:openid_relying_party)
  check.assert(:scope_order, fields[:scope] == requested.uniq.select { |scope| common.include?(scope) }.join(" "))
  check.assert(:all_additions, fields.fetch(:supported).sort == combined.sort)
  choices = policy.merge_policies.dig("openid_relying_party", "choice", "one_of")
  check.assert(:common_choices, choices.sort == ["common", *common].sort)
  check.assert(:fixed_value, fields[:enabled] == false)
  check.assert(:idempotent, policy.merge_and_apply(result) == result)
  check.assert(:input_unchanged, metadata == {openid_relying_party: {scope: requested.join(" "), choice: "common"}})
rescue OmniauthOpenidFederation::ValidationError
  check.assert(:valid_chain, false)
end
