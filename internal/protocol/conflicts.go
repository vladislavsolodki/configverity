package protocol

import (
	"encoding/json"
	"errors"
	"slices"
)

// validatePolicyConflicts rejects contradictory requirements only when they overlap in observation scope.
func validatePolicyConflicts(rules []Rule, specs map[string]ObservationSpec) error {
	for i, first := range rules {
		for _, second := range rules[i+1:] {
			if first.Observation != second.Observation ||
				incompatibleScope(first.Instance, second.Instance) ||
				incompatibleScope(first.Environment, second.Environment) {
				continue
			}
			if conflict(first, second, specs[first.Observation].Type) {
				return errors.New("contradictory scoped configuration rules")
			}
		}
	}
	return nil
}

// incompatibleScope detects distinct scoped requirements that cannot apply to the same observation.
func incompatibleScope(a, b string) bool { return a != "" && b != "" && a != b }

// conflict checks whether two rules in a shared scope can both be satisfied.
func conflict(a, b Rule, kind string) bool {
	if a.Observation == "" {
		if a.Operator == b.Operator {
			return false
		}
		left, _ := Normalize("identity", a.Value)
		right, _ := Normalize("identity", b.Value)
		return Equal(left, right)
	}
	if a.Operator == "absent" || b.Operator == "absent" {
		return a.Operator != b.Operator
	}
	if a.Operator == "sourceIn" && b.Operator == "sourceIn" {
		return len(a.Allowed) > 0 && !slices.ContainsFunc(a.Allowed, func(raw json.RawMessage) bool {
			value, _ := Normalize("identity", raw)
			return accepts(b, "identity", value)
		})
	}
	return conflictsWith(a, b, kind) || conflictsWith(b, a, kind)
}

// conflictsWith evaluates the directional contradiction cases for a supported rule pairing.
func conflictsWith(left, right Rule, kind string) bool {
	if right.Operator == "sourceIn" {
		return false
	}
	if left.Operator == "eq" || left.Operator == "in" {
		values := left.Allowed
		if left.Operator == "eq" {
			values = []json.RawMessage{left.Value}
		}
		return !slices.ContainsFunc(values, func(raw json.RawMessage) bool {
			value, _ := Normalize(kind, raw)
			return accepts(right, kind, value)
		})
	}
	if left.Operator == "min" && right.Operator == "max" {
		minimum, _ := Normalize(kind, left.Value)
		maximum, _ := Normalize(kind, right.Value)
		order, compatible := Order(minimum, maximum)
		return compatible && order > 0
	}
	return false
}

// accepts compares a normalized literal with a rule for static contradiction detection.
func accepts(rule Rule, kind string, value any) bool {
	switch rule.Operator {
	case "eq":
		expected, _ := Normalize(kind, rule.Value)
		return Equal(value, expected)
	case "in", "sourceIn":
		return slices.ContainsFunc(rule.Allowed, func(raw json.RawMessage) bool {
			allowed, _ := Normalize(kind, raw)
			return Equal(value, allowed)
		})
	case "min", "max":
		bound, _ := Normalize(kind, rule.Value)
		order, compatible := Order(value, bound)
		return compatible && (rule.Operator == "min" && order >= 0 || rule.Operator == "max" && order <= 0)
	default:
		return true
	}
}
