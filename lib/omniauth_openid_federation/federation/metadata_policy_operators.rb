# frozen_string_literal: true

module OmniauthOpenidFederation
  module Federation
    # OpenID Federation 1.0, section 6.1.3.1. Validate each rule and every intermediate merge.
    module MetadataPolicyOperators
      OPERATORS = %w[value add default one_of subset_of superset_of essential].freeze

      private

      def merge_operator(operator, left, right)
        case operator
        when "value", "default"
          raise ValidationError, "Conflicting '#{operator}' operators" unless left == right
          left
        when "one_of"
          intersection = left & right
          raise ValidationError, "Conflicting 'one_of' operators" if intersection.empty?
          intersection
        when "subset_of" then left & right
        when "add", "superset_of" then left | right
        when "essential" then left || right
        else
          right
        end
      end

      def validate_operator(operator, value)
        valid = case operator
        when "value" then value.nil? || scalar_or_array?(value)
        when "default" then scalar_or_array?(value)
        when "essential" then value == true || value == false
        when "one_of", "add", "subset_of", "superset_of"
          list?(value)
        else
          OmniauthOpenidFederation::Logger.warn("[MetadataPolicyMerger] Unknown operator: #{operator}")
          true
        end
        raise ValidationError, "Invalid metadata policy operator '#{operator}'" unless valid
      end

      def scalar_or_array?(value)
        value.is_a?(String) || value.is_a?(Numeric) || value == true || value == false || value.is_a?(Array)
      end

      def list?(value)
        value.is_a?(Array) && value.all? { |item| item.is_a?(String) || item.is_a?(Numeric) || item.is_a?(Hash) }
      end

      def validate_combination(rule)
        return if rule.size < 2

        choices = rule["one_of"]
        allowed = rule["subset_of"]
        required = rule["superset_of"]
        additions = rule["add"]
        if choices && (allowed || required || additions)
          raise ValidationError, "Cannot combine one_of with array operators"
        end
        ensure_subset(required, allowed)
        ensure_subset(additions, allowed)
        validate_fixed_value(rule) if rule.key?("value")
      end

      def validate_fixed_value(rule)
        value = rule["value"]
        choices = rule["one_of"]
        if value.nil? && (rule["essential"] || rule.key?("default"))
          raise ValidationError, "Cannot remove a required or defaulted field"
        end
        if choices && !choices.include?(value)
          raise ValidationError, "Conflicting value and one_of"
        end
        validate_array_bounds(value, rule["subset_of"], rule["superset_of"], rule["add"])
      end

      def validate_array_bounds(value, allowed, required, additions)
        return unless allowed || required || additions

        raise ValidationError, "Expected an array value" unless list?(value)
        ensure_subset(value, allowed)
        ensure_subset(required, value)
        ensure_subset(additions, value)
      end

      def ensure_subset(subset, superset)
        return unless subset && superset
        raise ValidationError, "Inconsistent metadata policy bounds" unless (subset - superset).empty?
      end

      def apply_parameter_policy(fields, key, rule)
        scope = key == :scope || key == "scope"
        value = apply_modifiers(fields[key], rule, scope)
        if value.nil?
          raise ValidationError, "Metadata parameter '#{key}' is marked as essential but is absent" if rule["essential"]
          fields.delete(key)
        else
          value = check_constraints(key, value, rule)
          fields[key] = (scope && value.is_a?(Array)) ? value.join(" ") : value
        end
      end

      def validate_operand(value, rule)
        if (rule.key?("value") || rule.key?("default")) && !value.nil? && !scalar_or_array?(value)
          raise ValidationError, "Unsupported metadata value"
        end
      end

      def apply_modifiers(value, rule, scope)
        validate_operand(value, rule)
        value = value.split if scope && value.is_a?(String)
        value = deep_dup(rule["value"]) if rule.key?("value")
        return add_values(value, rule["add"]) if rule["add"]

        (value.nil? && rule.key?("default")) ? deep_dup(rule["default"]) : value
      end

      def add_values(value, additions)
        raise ValidationError, "Expected array for add" unless value.nil? || list?(value)
        (value || []) | deep_dup(additions)
      end

      def check_constraints(key, value, rule)
        choices = rule["one_of"]
        if choices && !choices.include?(value)
          raise ValidationError, "Metadata parameter '#{key}' is not in one_of list"
        end
        allowed = rule["subset_of"]
        required = rule["superset_of"]
        return value unless allowed || required

        raise ValidationError, "Expected array for '#{key}'" unless list?(value)
        value &= allowed if allowed
        if required && !(required - value).empty?
          raise ValidationError, "Metadata parameter '#{key}' does not contain all required values"
        end
        value
      end
    end
  end
end
