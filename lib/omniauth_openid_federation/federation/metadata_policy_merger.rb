# frozen_string_literal: true

require_relative "../logger"
require_relative "../errors"
require_relative "metadata_policy_operators"

module OmniauthOpenidFederation
  module Federation
    # OpenID Federation 1.0, section 6.1.4. The resolver returns statements leaf first.
    class MetadataPolicyMerger
      include MetadataPolicyOperators

      def initialize(trust_chain:)
        @trust_chain = trust_chain
      end

      def merge_policies
        deep_dup(resolution.first)
      end

      def apply_policies(entity_metadata)
        policies, overrides = resolution
        result = deep_dup(entity_metadata)
        each_name(result) do |name, fields|
          entity_type = result.key?(name) ? name : name.to_sym
          raise ValidationError, "Invalid entity metadata" unless fields.is_a?(Hash)
          if overrides.key?(name)
            each_name(overrides[name]) do |field, value|
              fields[field_key(fields, field, entity_type)] = deep_dup(value)
            end
          end
          next unless policies[name]

          policies[name].each do |field, rule|
            apply_parameter_policy(fields, field_key(fields, field, entity_type), rule)
          end
        end
        result
      end

      def merge_and_apply(entity_metadata)
        apply_policies(entity_metadata)
      end

      private

      def resolution
        @resolution ||= resolve_policies
      end

      def field_key(fields, field, entity_type)
        symbol = field.to_sym
        if fields.key?(field)
          if fields.key?(symbol) && fields.each_key.any? { |key| key == symbol }
            raise ValidationError, "Duplicate metadata field"
          end
          field
        elsif fields.key?(symbol) || entity_type.is_a?(Symbol)
          symbol
        else
          field
        end
      end

      def resolve_policies
        statements = @trust_chain.filter_map do |statement|
          parsed = statement.is_a?(Hash) ? statement : statement.parse
          next unless parsed[:is_subordinate_statement] || parsed["is_subordinate_statement"]

          next statement.decode_payload unless statement.is_a?(Hash)

          # EntityStatement#parse includes nil placeholders for omitted optional claims.
          statement.key?(:is_subordinate_statement) ? statement.compact : statement
        end

        statements.each do |statement|
          next unless statement.key?(:metadata_policy_crit) || statement.key?("metadata_policy_crit")
          critical = statement.fetch(:metadata_policy_crit) { statement["metadata_policy_crit"] }
          unless critical.is_a?(Array) && (critical - OPERATORS).empty?
            raise ValidationError, "Unsupported critical metadata policy operator"
          end
        end

        merged = {}
        statements.reverse_each do |statement|
          policy = statement.fetch(:metadata_policy) { statement.fetch("metadata_policy", {}) }
          each_name(policy) do |entity, fields|
            existing = merged[entity] ||= {}
            each_name(fields) do |field, rule|
              existing[field] = merge_rule(existing[field], rule)
            end
          end
        end
        [deep_dup(merged), immediate_overrides(statements.first || {})]
      end

      def immediate_overrides(statement)
        metadata = statement.fetch(:metadata) { statement.fetch("metadata", {}) }
        overrides = {}
        each_name(metadata) do |name, fields|
          raise ValidationError, "Invalid metadata override" unless fields.is_a?(Hash)
          overrides[name] = deep_dup(fields)
        end
        overrides
      end

      def each_name(object)
        raise ValidationError, "Expected metadata object" unless object.is_a?(Hash)
        object.each do |key, value|
          if key.is_a?(Symbol) && object.key?(key.name)
            raise ValidationError, "Duplicate metadata name"
          end
          yield key.to_s, value
        end
      end

      def merge_rule(existing, rule)
        raise ValidationError, "Expected parameter policy object" unless rule.is_a?(Hash)
        normalized = rule.transform_keys(&:to_s)
        raise ValidationError, "Duplicate operator" unless normalized.size == rule.size
        normalized.each { |operator, value| validate_operator(operator, value) }
        validate_combination(normalized)
        return normalized unless existing

        existing.merge!(normalized) do |operator, left, right|
          merge_operator(operator, left, right)
        end
        validate_combination(existing)
        existing
      end

      def deep_dup(value)
        case value
        when Hash
          value.transform_values { |item| deep_dup(item) }
        when Array
          value.map { |item| deep_dup(item) }
        when String
          value.dup
        else
          value
        end
      end
    end
  end
end
