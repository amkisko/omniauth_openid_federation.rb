require "spec_helper"

RSpec.describe OmniauthOpenidFederation::Federation::MetadataPolicyMerger do
  def merger(*rules)
    chain = rules.reverse.map do |rule|
      {is_subordinate_statement: true, metadata_policy: {openid_provider: {field: rule}}}
    end
    described_class.new(trust_chain: chain)
  end

  def merge(*rules)
    merger(*rules).merge_policies.fetch("openid_provider").fetch("field")
  end

  def apply(rule, fields = {})
    merger(rule).merge_and_apply(openid_provider: fields).fetch(:openid_provider)
  end

  # OpenID Federation 1.0, section 6.1.3.1. Compare membership independently of array order.
  %w[add superset_of subset_of one_of].each do |operator|
    it "combines every ordered pair of subsets of {a, b} for #{operator}", :aggregate_failures do
      sets = [[], %w[a], %w[b], %w[a b]]
      sets.product(sets).each do |left, right|
        rules = [{operator => left}, {operator => right}]
        union = %w[add superset_of].include?(operator)
        expected = %w[a b].select do |item|
          membership = [left.include?(item), right.include?(item)]
          union ? membership.any? : membership.all?
        end
        if operator == "one_of" && expected.empty?
          expect { merge(*rules) }.to raise_error(OmniauthOpenidFederation::ValidationError), rules.inspect
        else
          expect(merge(*rules).fetch(operator)).to match_array(expected), rules.inspect
        end
      end
    end
  end

  it "retains an empty intersection through another statement" do
    expect(merge({subset_of: ["a"]}, {subset_of: ["b"]}, {subset_of: ["b"]})).to eq("subset_of" => [])
  end

  it "requires a field if any authority requires it", :aggregate_failures do
    [true, false].repeated_permutation(3) do |flags|
      rules = flags.map { |flag| {essential: flag} }
      expect(merge(*rules)).to eq("essential" => flags.any?), flags.inspect
    end
  end

  it "never returns a partial result after a failed merge" do
    policy = merger({one_of: ["a"]}, {one_of: ["b"]})
    2.times { expect { policy.merge_policies }.to raise_error(OmniauthOpenidFederation::ValidationError) }
  end

  [true, false].each do |required|
    it "filters arrays and distinguishes absence with essential=#{required}", :aggregate_failures do
      rule = {essential: required, subset_of: %w[a b c]}
      expect(apply(rule, field: %w[a e])).to eq(field: ["a"])
      expect(apply(rule, field: %w[d e])).to eq(field: [])
      if required
        expect { apply(rule) }.to raise_error(OmniauthOpenidFederation::ValidationError)
      else
        expect(apply(rule)).to eq({})
      end
    end
  end

  it "treats false and empty arrays as present and initializes missing fields", :aggregate_failures do
    expect(apply({default: false})).to eq(field: false)
    expect(apply({essential: true, default: true}, field: false)).to eq(field: false)
    expect(apply({default: ["a"]}, field: [])).to eq(field: [])
    expect(apply({add: ["a"], default: ["b"]})).to eq(field: ["a"])
  end

  it "rejects unequal values including false and explicit removal", :aggregate_failures do
    [{value: false}, {value: nil}, {default: false}].each do |rule|
      expect { merge(rule, {rule.keys.first => true}) }.to raise_error(OmniauthOpenidFederation::ValidationError)
    end
  end

  it "updates string keys without leaving an unfiltered copy or changing the input", :aggregate_failures do
    metadata = {"openid_provider" => {"field" => %w[a b]}}
    result = merger(subset_of: ["b"]).merge_and_apply(metadata)
    expect(result).to eq("openid_provider" => {"field" => ["b"]})
    expect(metadata).to eq("openid_provider" => {"field" => %w[a b]})
  end

  it "does not share mutable results with the next application" do
    policy = merger(value: ["a"])
    policy.apply_policies({openid_provider: {}})[:openid_provider][:field] << "b"
    expect(policy.apply_policies({openid_provider: {}})).to eq(openid_provider: {field: ["a"]})
  end

  it "rejects inconsistent bounds even if the field is absent", :aggregate_failures do
    [
      [{subset_of: ["a"]}, {superset_of: ["b"]}],
      [{subset_of: ["a"]}, {add: ["b"]}],
      [{value: ["b"]}, {subset_of: ["a"]}],
      [{value: ["a"]}, {superset_of: ["b"]}],
      [{value: ["a"]}, {add: ["b"]}],
      [{value: nil}, {essential: true}],
      [{value: nil}, {default: "a"}],
      [{value: "b"}, {one_of: ["a"]}],
      [{one_of: ["a"]}, {subset_of: ["a"]}]
    ].each do |rules|
      expect { merge(*rules) }.to raise_error(OmniauthOpenidFederation::ValidationError), rules.inspect
    end
  end

  it "checks both the operator and the field types", :aggregate_failures do
    [{essential: "yes"}, {subset_of: "a"}, {default: nil}, {add: [true]}].each do |rule|
      expect { merge(rule) }.to raise_error(OmniauthOpenidFederation::ValidationError)
    end
    expect { apply({subset_of: ["a"]}, field: "a") }.to raise_error(OmniauthOpenidFederation::ValidationError)
  end

  it "uses array operators on the space-separated scope field" do
    rule = {openid_relying_party: {scope: {subset_of: %w[openid email]}}}
    policy = described_class.new(trust_chain: [{is_subordinate_statement: true, metadata_policy: rule}])
    expect(policy.apply_policies(openid_relying_party: {scope: "openid profile"}))
      .to eq(openid_relying_party: {scope: "openid"})
  end

  it "rejects an unsupported operator declared critical elsewhere in the chain" do
    statements = [
      {is_subordinate_statement: true, metadata_policy_crit: ["custom"]},
      {is_subordinate_statement: true, metadata_policy: {openid_provider: {field: {custom: true}}}}
    ]
    expect { described_class.new(trust_chain: statements).merge_policies }
      .to raise_error(OmniauthOpenidFederation::ValidationError)
  end

  it "applies only the immediate superior's overrides to existing entity types before filtering" do
    statements = [
      {is_subordinate_statement: true, metadata: {openid_provider: {field: %w[b c]}, other: {field: "x"}}},
      {is_subordinate_statement: true, metadata: {openid_provider: {field: ["a"]}},
       metadata_policy: {openid_provider: {field: {subset_of: %w[a b]}}}}
    ]
    policy = described_class.new(trust_chain: statements)
    expect(policy.merge_and_apply(openid_provider: {field: ["a"]})).to eq(openid_provider: {field: ["b"]})
  end

  it "does not create a missing entity type from a policy" do
    expect(merger(default: true).merge_and_apply({})).to eq({})
  end

  it "rejects malformed or ambiguous policies", :aggregate_failures do
    [false, {"openid_provider" => []}, {openid_provider: {field: []}},
      {openid_provider: {field: {:essential => true, "essential" => false}}}].each do |policy|
      statement = {is_subordinate_statement: true, metadata_policy: policy}
      expect { described_class.new(trust_chain: [statement]).merge_policies }
        .to raise_error(OmniauthOpenidFederation::ValidationError)
    end
  end

  it "rejects ambiguous field and entity names", :aggregate_failures do
    [{:openid_provider => {field: "a"}, "openid_provider" => {field: "b"}},
      {openid_provider: {:field => "a", "field" => "b"}}].each do |metadata|
      expect { merger(essential: true).merge_and_apply(metadata) }
        .to raise_error(OmniauthOpenidFederation::ValidationError)
    end
  end

  it "keeps resolved metadata independent of changes to the returned policy" do
    policy = merger(subset_of: ["a"])
    policy.merge_policies["openid_provider"]["field"]["subset_of"].clear
    expect(policy.merge_and_apply(openid_provider: {field: ["a"]})).to eq(openid_provider: {field: ["a"]})
  end

  it "validates the final intersection against the combined lower bound" do
    constraints = {subset_of: %w[a b], superset_of: ["b"]}
    expect(apply(constraints, field: %w[b c])).to eq(field: ["b"])
    expect { apply(constraints, field: %w[a c]) }.to raise_error(OmniauthOpenidFederation::ValidationError)
  end

  it "checks the operand types before replacing or defaulting a field", :aggregate_failures do
    expect { apply({value: "a"}, field: {}) }.to raise_error(OmniauthOpenidFederation::ValidationError)
    expect { apply({default: true}, field: {}) }.to raise_error(OmniauthOpenidFederation::ValidationError)
    expect { apply({one_of: ["a"]}, field: false) }.to raise_error(OmniauthOpenidFederation::ValidationError)
  end

  it "rejects malformed critical lists and metadata overrides", :aggregate_failures do
    [{metadata_policy_crit: [false]}, {metadata_policy_crit: "custom"}, {metadata: []}, {metadata: false}].each do |claim|
      statement = {is_subordinate_statement: true}.merge(claim)
      expect { described_class.new(trust_chain: [statement]).apply_policies(openid_provider: {}) }
        .to raise_error(OmniauthOpenidFederation::ValidationError)
    end
  end

  it "accepts optional claims omitted by the issuer in parsed statement hashes" do
    parsed = {is_subordinate_statement: true, metadata_policy: nil, metadata_policy_crit: nil, metadata: {}}
    expect(described_class.new(trust_chain: [parsed]).merge_policies).to eq({})
  end

  it "distinguishes one indifferent key from two conflicting keys" do
    metadata = {openid_provider: {field: ["b"]}}.with_indifferent_access
    result = merger(subset_of: ["a"]).merge_and_apply(metadata)
    expect(result.dig("openid_provider", "field")).to eq([])
  end

  it "uses a consistent snapshot of policy values and immediate overrides" do
    fields = {field: ["a"]}
    policy = described_class.new(trust_chain: [{is_subordinate_statement: true, metadata: {openid_provider: fields}}])
    policy.merge_policies
    fields[:field].clear
    expect(policy.apply_policies(openid_provider: {})).to eq(openid_provider: {field: ["a"]})
  end
end
