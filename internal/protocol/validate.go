package protocol

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// observationKinds lists the distinct runtime readers a contract can select.
var observationKinds = []string{"environment", "binder", "configurationObject", "componentSetting", "componentActivation", "componentIdentity"}

// observationStates separates available observations from the reasons evidence might be unusable.
var observationStates = []string{"present", "missing", "null", "invalid", "unavailable", "protected"}

// exports lists the disclosure policies a capture selection supports.
var exports = []string{"value", "presence", "protected"}

// sources lists the safe, interoperable provenance categories carried by evidence.
var sources = []string{"commandLine", "environment", "systemProperties", "packaged", "externalFile", "imported", "applicationDefault", "frameworkDefault", "programmatic", "other"}

// assertionOutcomes lists recognized outcomes from trusted or imported behavioral evidence.
var assertionOutcomes = []string{"pass", "fail", "error", "skipped", "missing", "inconclusive"}

// ValidateContract checks declared identities, observations, rules, and assertions,
// including the minimum evidence required by the explicit verification mode.
func ValidateContract(contract Contract) error {
	if !ID(contract.Application) || !ID(contract.Environment) {
		return errors.New("invalid application or environment identity")
	}
	specs, err := validateObservationSpecs(contract.Observations)
	if err != nil {
		return err
	}
	if err := validateRules(contract.Rules, specs); err != nil {
		return err
	}
	if err := validateAssertionSpecs(contract.Assertions); err != nil {
		return err
	}
	if contract.Diagnosis != nil && contract.Matrix == nil {
		return errors.New("diagnosis selection requires a matrix")
	}
	return validateVerificationMode(contract)
}

// validateVerificationMode rejects ambiguous scopes before evidence is produced or checked.
func validateVerificationMode(contract Contract) error {
	switch contract.Mode {
	case "":
		return errors.New("verification mode is required: choose behavior-only, configuration-only, or combined")
	case BehaviorOnly:
		if len(contract.Observations)+len(contract.Rules) != 0 {
			return errors.New("behavior-only verification cannot contain configuration requirements")
		}
	case ConfigurationOnly:
		if len(contract.Assertions) != 0 {
			return errors.New("configuration-only verification cannot contain behavioral assertions")
		}
	case Combined:
	default:
		return errors.New("unknown verification mode")
	}
	if contract.Mode != ConfigurationOnly && !slices.ContainsFunc(contract.Assertions, func(spec AssertionSpec) bool { return spec.Required }) {
		return errors.New("behavior verification requires a required assertion")
	}
	if contract.Mode != BehaviorOnly && len(contract.Rules) == 0 && !slices.ContainsFunc(contract.Observations, func(spec ObservationSpec) bool { return spec.Required }) {
		return errors.New("configuration verification requires a rule or required observation")
	}
	return nil
}

// validateObservationSpecs indexes logical selections after checking reader, representation and binding constraints.
func validateObservationSpecs(observations []ObservationSpec) (map[string]ObservationSpec, error) {
	specs := make(map[string]ObservationSpec)
	for _, spec := range observations {
		if !ID(spec.ID) || !slices.Contains(observationKinds, spec.Kind) || !ValueType(spec.Type) ||
			!slices.Contains(exports, spec.Export) || len(spec.Bindings) == 0 {
			return nil, errors.New("invalid observation definition")
		}
		if _, exists := specs[spec.ID]; exists {
			return nil, errors.New("duplicate observation identity")
		}
		if !validReleaseBindings(spec.Bindings) {
			return nil, errors.New("invalid physical binding")
		}
		specs[spec.ID] = spec
	}
	return specs, nil
}

// validReleaseBindings checks the physical names selected for individual releases.
func validReleaseBindings(bindings map[string]string) bool {
	for release, binding := range bindings {
		if (release != "*" && !ID(release)) || !validBinding(binding) {
			return false
		}
	}
	return true
}

// validateRules verifies that rule operands refer to compatible declared observations and validates their scope.
func validateRules(rules []Rule, specs map[string]ObservationSpec) error {
	seen := make(map[string]bool)
	for _, rule := range rules {
		if !validRuleIdentity(rule, specs) || seen[rule.ID] {
			return errors.New("invalid or duplicate rule identity")
		}
		seen[rule.ID] = true
		if err := validateRule(rule, specs); err != nil {
			return err
		}
	}
	return validatePolicyConflicts(rules, specs)
}

// validRuleIdentity checks identifiers and the existence of the referenced observation.
func validRuleIdentity(rule Rule, specs map[string]ObservationSpec) bool {
	observation, prefixed := strings.CutPrefix(rule.ID, "observation.")
	return ID(rule.ID) && (rule.Instance == "" || ID(rule.Instance)) &&
		(rule.Environment == "" || ID(rule.Environment)) &&
		!strings.HasPrefix(rule.ID, "execution.") && !strings.HasPrefix(rule.ID, "assertion.") &&
		(!prefixed || specs[observation].ID == "")
}

// validateAssertionSpecs rejects unspecified or contradictory evidence sources before planning runs.
func validateAssertionSpecs(assertions []AssertionSpec) error {
	seen := make(map[string]bool)
	for _, assertion := range assertions {
		if !ID(assertion.ID) || seen[assertion.ID] || !slices.Contains([]string{"structured", "junit", "startup", "exit"}, assertion.Source) {
			return errors.New("invalid or duplicate assertion definition")
		}
		if (assertion.Source == "exit") != (assertion.Exit != nil) ||
			(assertion.Exit != nil && (*assertion.Exit < 0 || *assertion.Exit > 255)) {
			return errors.New("invalid exit assertion")
		}
		if (assertion.Source == "junit") != (len(assertion.Tests) > 0) {
			return errors.New("invalid JUnit mapping")
		}
		if !validReleaseBindings(assertion.Tests) {
			return errors.New("invalid JUnit test identity")
		}
		seen[assertion.ID] = true
	}
	return nil
}

// validBinding bounds physical names used by the collector independently of logical protocol IDs.
func validBinding(value string) bool {
	if value == "" || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

// validateRule checks the selected operation against both observation type and disclosure policy.
func validateRule(rule Rule, specs map[string]ObservationSpec) error {
	if rule.Operator == "activeProfile" || rule.Operator == "forbidProfile" {
		if rule.Observation == "" && rule.Other == "" && len(rule.Allowed) == 0 && validRuleValue("identity", rule.Value) {
			return nil
		}
		return errors.New("invalid profile rule")
	}
	spec, exists := specs[rule.Observation]
	if !exists {
		return errors.New("rule refers to an unknown observation")
	}
	return validateObservationRule(rule, spec, specs[rule.Other])
}

// errUnsupportedRule is shared by invalid rule forms that cannot be evaluated safely.
var errUnsupportedRule = errors.New("invalid or unsupported observation rule")

// validateObservationRule checks an observation rule's supported operands before verification.
func validateObservationRule(rule Rule, spec, other ObservationSpec) error {
	var valid bool
	switch rule.Operator {
	case "present", "absent":
		valid = rule.Other == "" && len(rule.Value) == 0 && len(rule.Allowed) == 0
	case "sourceIn":
		return validateSourceRule(rule)
	case "eq", "min", "max":
		valid = validComparisonValue(rule, spec)
	case "in":
		return validateAllowedRule(rule, spec)
	case "sameAs", "lessOrEqual", "greaterOrEqual":
		valid = validComparisonObservations(rule, spec, other)
	}
	if !valid {
		return errUnsupportedRule
	}
	return nil
}

// validateSourceRule constrains provenance tests to known categories and supported operations.
func validateSourceRule(rule Rule) error {
	if rule.Other != "" || len(rule.Value) != 0 || len(rule.Allowed) == 0 {
		return errUnsupportedRule
	}
	seen := map[string]bool{}
	for _, raw := range rule.Allowed {
		source, err := Normalize("identity", raw)
		if err != nil || !slices.Contains(sources, source.(string)) || seen[source.(string)] {
			return errors.New("invalid source rule")
		}
		seen[source.(string)] = true
	}
	return nil
}

// validComparisonValue checks that a rule's literal can be compared under the selected observation type.
func validComparisonValue(rule Rule, spec ObservationSpec) bool {
	return spec.Export == "value" && len(rule.Allowed) == 0 && rule.Other == "" &&
		(rule.Operator == "eq" || orderedType(spec.Type)) && validRuleValue(spec.Type, rule.Value)
}

// validateAllowedRule validates the allowable values before the rule is used to judge evidence.
func validateAllowedRule(rule Rule, spec ObservationSpec) error {
	if spec.Export != "value" || rule.Other != "" || len(rule.Value) != 0 || len(rule.Allowed) == 0 {
		return errUnsupportedRule
	}
	for _, raw := range rule.Allowed {
		if !validRuleValue(spec.Type, raw) {
			return errors.New("invalid allowed typed value")
		}
	}
	return nil
}

// validComparisonObservations limits cross-observation comparisons to compatible value exports.
func validComparisonObservations(rule Rule, spec, other ObservationSpec) bool {
	return other.ID != "" && other.ID != spec.ID && spec.Export == "value" && other.Export == "value" &&
		spec.Type == other.Type && (rule.Operator == "sameAs" || orderedType(spec.Type)) &&
		len(rule.Value) == 0 && len(rule.Allowed) == 0
}

// validRuleValue reuses runtime normalization for policy literals, keeping their comparison semantics aligned.
func validRuleValue(kind string, value []byte) bool {
	_, err := Normalize(kind, value)
	return err == nil
}

// orderedType identifies representations for which the verifier defines a numeric order.
func orderedType(kind string) bool {
	return slices.Contains([]string{"integer", "decimal", "duration", "dataSize"}, kind)
}

// MakeCapture resolves observation bindings for a specific release and emits them in stable ID order.
func MakeCapture(contract Contract, release string) (CapturePlan, error) {
	if !ID(release) {
		return CapturePlan{}, errors.New("invalid release identity")
	}
	plan := CapturePlan{Header: Document("capturePlan"), Application: contract.Application,
		Release: release, Observations: []CaptureObservation{}}
	for _, spec := range contract.Observations {
		binding, exists := spec.Bindings[release]
		if !exists {
			binding, exists = spec.Bindings["*"]
		}
		if exists {
			plan.Observations = append(plan.Observations, CaptureObservation{ID: spec.ID, Binding: binding,
				Kind: spec.Kind, Type: spec.Type, Export: spec.Export})
		}
	}
	slices.SortFunc(plan.Observations, func(a, b CaptureObservation) int { return strings.Compare(a.ID, b.ID) })
	return plan, nil
}

// ValidateCapture checks capture identities and rejects invalid or duplicate selections.
func ValidateCapture(plan CapturePlan) error {
	if !ID(plan.Application) || !ID(plan.Release) {
		return errors.New("invalid capture identity")
	}
	seen := map[string]bool{}
	for _, spec := range plan.Observations {
		if !ID(spec.ID) || seen[spec.ID] || !validBinding(spec.Binding) || !ValueType(spec.Type) ||
			!slices.Contains(observationKinds, spec.Kind) || !slices.Contains(exports, spec.Export) {
			return errors.New("invalid capture observation")
		}
		seen[spec.ID] = true
	}
	return nil
}

// ValidateSnapshot checks the capture metadata and ensures that only permitted states carry values.
func ValidateSnapshot(snapshot Snapshot) error {
	if !ID(snapshot.Application) || !ID(snapshot.Release) || !ID(snapshot.Environment) ||
		!ID(snapshot.Instance) || !IsDigest(snapshot.CapturePlan) {
		return errors.New("invalid snapshot identity")
	}
	if _, err := time.Parse(time.RFC3339Nano, snapshot.CapturedAt); err != nil {
		return errors.New("invalid snapshot timestamp")
	}
	if !validSnapshotProfiles(snapshot.ActiveProfiles, snapshot.ProfilesKnown) ||
		!validSnapshotProfiles(snapshot.DefaultProfiles, snapshot.ProfilesKnown) {
		return errors.New("invalid profile identity")
	}
	return validateSnapshotObservations(snapshot.Observations)
}

// validSnapshotProfiles checks names and rejects a profile list that contradicts the disclosure status.
func validSnapshotProfiles(profiles []string, known bool) bool {
	seen := map[string]bool{}
	for _, profile := range profiles {
		if !ID(profile) || seen[profile] || !known {
			return false
		}
		seen[profile] = true
	}
	return true
}

// validateSnapshotObservations requires unique logical observations with a well-formed state and payload.
func validateSnapshotObservations(observations []Observation) error {
	seen := map[string]bool{}
	for _, observation := range observations {
		if !ID(observation.ID) || seen[observation.ID] || !ValueType(observation.Type) ||
			!slices.Contains(observationKinds, observation.Kind) || !slices.Contains(observationStates, observation.State) {
			return errors.New("invalid or duplicate snapshot observation")
		}
		seen[observation.ID] = true
		if err := validateSnapshotValue(observation); err != nil {
			return err
		}
		if err := validateSnapshotOrigin(observation); err != nil {
			return err
		}
	}
	return nil
}

// validateSnapshotValue prevents withheld or missing evidence from carrying a comparison value.
func validateSnapshotValue(observation Observation) error {
	if observation.State == "present" {
		if _, err := Normalize(observation.Type, observation.Value); err != nil {
			return errors.New("invalid observation value")
		}
	} else if len(observation.Value) != 0 {
		return errors.New("unavailable observation contains a value")
	}
	return nil
}

// validateSnapshotOrigin checks that safe provenance metadata is consistent with the reported source.
func validateSnapshotOrigin(observation Observation) error {
	if observation.Source != "" && !slices.Contains(sources, observation.Source) {
		return errors.New("unsupported origin category")
	}
	if observation.Provenance != "" &&
		!slices.Contains([]string{"partial", "available", "unavailable"}, observation.Provenance) {
		return errors.New("unsupported provenance state")
	}
	if location := observation.Location; location != nil &&
		(location.Line < 1 || location.Column < 1 || observation.Provenance != "available" ||
			observation.Source != "packaged" && observation.Source != "externalFile") {
		return errors.New("invalid or unverified origin location")
	}
	for _, candidate := range observation.Candidates {
		if !slices.Contains(sources, candidate) {
			return errors.New("unsupported origin candidate")
		}
	}
	return nil
}

// ValidateAssertions rejects duplicate assertion IDs and unsupported behavioral outcomes.
func ValidateAssertions(assertions []Assertion) error {
	seen := map[string]bool{}
	for _, assertion := range assertions {
		if !ID(assertion.ID) || seen[assertion.ID] || !slices.Contains(assertionOutcomes, assertion.Outcome) {
			return errors.New("invalid or duplicate test assertion")
		}
		seen[assertion.ID] = true
	}
	return nil
}
