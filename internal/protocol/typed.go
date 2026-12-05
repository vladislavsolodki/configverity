package protocol

import (
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

var (
	// identifier bounds logical IDs used in public evidence and derived filenames.
	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	// environmentKey limits environment targets to portable variable names.
	environmentKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// digestPattern accepts the canonical lowercase encoding of a SHA-256 digest.
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// integerPattern bounds integral strings before exact parsing.
	integerPattern = regexp.MustCompile(`^[+-]?[0-9]{1,128}$`)
	// decimalPattern bounds fixed-point strings and leaves exponent syntax outside the protocol.
	decimalPattern = regexp.MustCompile(`^[+-]?[0-9]{1,128}(\.[0-9]{1,128})?$`)
	// durationPattern captures a bounded quantity and a supported duration unit.
	durationPattern = regexp.MustCompile(`^([+-]?[0-9]{1,128}(?:\.[0-9]{1,128})?)(ns|us|µs|ms|s|m|h|d)$`)
	// sizePattern restricts data sizes to integral quantities and supported units.
	sizePattern = regexp.MustCompile(`^([+-]?[0-9]{1,128})(B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)$`)
)

var (
	// durationScales gives each accepted unit an exact nanosecond multiplier.
	durationScales = map[string]int64{"ns": 1, "us": 1000, "µs": 1000, "ms": 1000000, "s": 1000000000,
		"m": 60000000000, "h": 3600000000000, "d": 86400000000000}
	// sizeScales uses the binary multipliers defined for the protocol's size aliases.
	sizeScales = map[string]int64{"B": 1, "KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40,
		"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}
)

// ID reports whether value has the supported syntax for a logical protocol identifier.
func ID(value string) bool { return identifier.MatchString(value) }

// EnvKey reports whether value has the allowed syntax for an environment variable name.
func EnvKey(value string) bool { return environmentKey.MatchString(value) }

// IsDigest reports whether value has the canonical lowercase SHA-256 digest syntax.
func IsDigest(value string) bool { return digestPattern.MatchString(value) }

// ValueType reports whether kind names a supported scalar or list representation.
func ValueType(kind string) bool {
	if scalar, list := strings.CutPrefix(kind, "list:"); list {
		return isScalar(scalar) && scalar != "presence" && scalar != "activation" && scalar != "identity"
	}
	return isScalar(kind)
}

// isScalar recognizes the atomic representations permitted by the wire protocol.
func isScalar(kind string) bool {
	switch kind {
	case "string", "boolean", "integer", "decimal", "duration", "dataSize", "presence", "activation", "identity":
		return true
	default:
		return false
	}
}

// Normalize parses the declared wire representation for exact comparison. Numeric,
// duration, and size observations are normalized without floating-point rounding.
func Normalize(kind string, raw json.RawMessage) (any, error) {
	value, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if element, list := strings.CutPrefix(kind, "list:"); list && ValueType(kind) {
		values, ok := value.([]any)
		if !ok {
			return nil, errors.New("list value required")
		}
		for i, item := range values {
			values[i], err = normalizeScalar(element, item)
			if err != nil {
				return nil, err
			}
		}
		return values, nil
	}
	return normalizeScalar(kind, value)
}

// normalizeScalar handles exact typed comparisons without coercing booleans or numbers between JSON forms.
func normalizeScalar(kind string, raw any) (any, error) {
	if kind == "boolean" || kind == "activation" {
		if value, ok := raw.(bool); ok {
			return value, nil
		}
		return nil, errors.New("boolean value required")
	}
	value, ok := raw.(string)
	if !ok {
		return nil, errors.New("string encoded value required")
	}
	switch kind {
	case "string":
		return value, nil
	case "identity":
		if ID(value) {
			return value, nil
		}
	case "presence":
		if value == "present" || value == "missing" {
			return value, nil
		}
	case "integer":
		if integerPattern.MatchString(value) {
			number, _ := new(big.Rat).SetString(value)
			return number, nil
		}
	case "decimal":
		if decimalPattern.MatchString(value) {
			number, _ := new(big.Rat).SetString(value)
			return number, nil
		}
	case "duration":
		return scale(value, durationPattern, durationScales)
	case "dataSize":
		return scale(value, sizePattern, sizeScales)
	}
	return nil, errors.New("value does not match the declared type")
}

// scale converts a supported unit to an exact bounded base-unit quantity.
func scale(value string, pattern *regexp.Regexp, scales map[string]int64) (*big.Rat, error) {
	match := pattern.FindStringSubmatch(value)
	if match == nil {
		return nil, errors.New("unsupported unit or number")
	}
	number, _ := new(big.Rat).SetString(match[1])
	exact := number.Mul(number, big.NewRat(scales[match[len(match)-1]], 1))
	if !exact.IsInt() || !exact.Num().IsInt64() {
		return nil, errors.New("unit quantity is out of range or has excess precision")
	}
	return exact, nil
}

// Equal compares normalized observations, retaining the order of list elements.
func Equal(left, right any) bool {
	switch l := left.(type) {
	case *big.Rat:
		r, ok := right.(*big.Rat)
		return ok && l.Cmp(r) == 0
	case string:
		r, ok := right.(string)
		return ok && l == r
	case bool:
		r, ok := right.(bool)
		return ok && l == r
	case []any:
		r, ok := right.([]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for i, item := range l {
			if !Equal(item, r[i]) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// Order compares compatible normalized ordered values and reports whether comparison was possible.
func Order(left, right any) (int, bool) {
	l, leftOK := left.(*big.Rat)
	r, rightOK := right.(*big.Rat)
	if leftOK && rightOK {
		return l.Cmp(r), true
	}
	return 0, false
}
