package verify

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// GatePolicy declares independently approved transitions, freshness, and required release evidence.
type GatePolicy struct {
	protocol.Header
	Application       string       `json:"application"`
	Environment       string       `json:"environment"`
	Previous          string       `json:"previous"`
	Candidate         string       `json:"candidate"`
	MaxAgeMillis      int          `json:"maxAgeMillis"`
	Transitions       []Transition `json:"transitions,omitempty"`
	Paths             []string     `json:"paths,omitempty"`
	Cells             []string     `json:"cells,omitempty"`
	ExpectedInstances []string     `json:"expectedInstances,omitempty"`
	Equivalent        []string     `json:"equivalentObservations,omitempty"`
}

// Transition authorizes an exact before-and-after value, source, or state for a selected observation.
type Transition struct {
	ID          string          `json:"id"`
	Observation string          `json:"observation"`
	Dimension   string          `json:"dimension"`
	From        json.RawMessage `json:"from"`
	To          json.RawMessage `json:"to"`
	Reason      string          `json:"reason"`
	Expires     string          `json:"expires,omitempty"`
	Required    bool            `json:"required"`
}

// Gate evaluates release obligations for the selected mode and reports verified violations
// separately from insufficient evidence. It does not choose or promote a baseline.
func Gate(contract protocol.Contract, policy GatePolicy, before, after protocol.Snapshot, instances []protocol.Snapshot,
	matrix *MatrixReport, clock time.Time) (protocol.Findings, error) {
	if policy.Application != contract.Application || policy.Environment != contract.Environment || policy.MaxAgeMillis < 1 ||
		!protocol.ID(policy.Previous) || !protocol.ID(policy.Candidate) || policy.Previous == policy.Candidate {
		return protocol.Findings{}, errors.New("release policy identity or freshness is invalid")
	}
	if contract.Mode == protocol.BehaviorOnly {
		return behaviorGate(policy, before, after, instances, matrix)
	}
	if policy.Previous != before.Release || policy.Candidate != after.Release {
		return protocol.Findings{}, errors.New("release snapshots do not match the policy identities")
	}
	report, err := configurationGate(contract, policy, before, after, instances, matrix, clock)
	report.Mode = contract.Mode
	return report, err
}

// behaviorGate requires behavioral matrix evidence and rejects configuration snapshots and approvals in this mode.
func behaviorGate(policy GatePolicy, before, after protocol.Snapshot, instances []protocol.Snapshot, matrix *MatrixReport) (protocol.Findings, error) {
	if before.Kind != "" || after.Kind != "" || len(instances) != 0 {
		return protocol.Findings{}, errors.New("behavior-only verification does not accept configuration snapshots")
	}
	if len(policy.Transitions)+len(policy.ExpectedInstances)+len(policy.Equivalent) != 0 {
		return protocol.Findings{}, errors.New("behavior-only verification cannot evaluate configuration approvals or fleet requirements")
	}
	checks, err := requiredCompatibility(policy, matrix, true)
	report := Report("releaseGateReport", checks)
	report.Mode = protocol.BehaviorOnly
	return report, err
}

// configurationGate checks freshness, permanent rules, and exact approvals independently.
// Authorizing a transition cannot waive a permanent rule.
func configurationGate(contract protocol.Contract, policy GatePolicy, before, after protocol.Snapshot, instances []protocol.Snapshot,
	matrix *MatrixReport, clock time.Time) (protocol.Findings, error) {
	left, err := Snapshot(contract, before)
	if err != nil {
		return protocol.Findings{}, err
	}
	right, err := Snapshot(contract, after)
	if err != nil {
		return protocol.Findings{}, err
	}
	permanent, err := Permanent(contract, after)
	if err != nil {
		return protocol.Findings{}, err
	}
	checks := append([]protocol.Finding{}, permanent.Checks...)
	for name, snapshot := range map[string]protocol.Snapshot{"baseline": before, "candidate": after} {
		checks = append(checks, decide("freshness."+name, EvidenceFresh(snapshot.CapturedAt, clock, policy.MaxAgeMillis),
			Incomplete, "snapshot-outside-freshness-window"))
	}
	transitionChecks, err := transitions(contract, policy, left, right, clock)
	if err != nil {
		return protocol.Findings{}, err
	}
	checks = append(checks, transitionChecks...)
	compatibility, err := requiredCompatibility(policy, matrix, len(contract.Assertions) > 0)
	if err != nil {
		return protocol.Findings{}, err
	}
	checks = append(checks, compatibility...)
	fleet, err := compareInstances(contract, policy, after, instances, right, clock)
	if err != nil {
		return protocol.Findings{}, err
	}
	return Report("releaseGateReport", append(checks, fleet...)), nil
}

// requiredCompatibility projects the policy's required path and cell outcomes from the matrix evidence.
func requiredCompatibility(policy GatePolicy, matrix *MatrixReport, assertions bool) ([]protocol.Finding, error) {
	paths, err := requiredPaths(policy.Paths, matrix)
	if err != nil {
		return nil, err
	}
	cells, err := requiredCells(policy.Cells, matrix)
	if err != nil {
		return nil, err
	}
	if assertions && len(policy.Paths)+len(policy.Cells) == 0 {
		return []protocol.Finding{Check("behavior", Incomplete, "behavioral-gate-path-not-declared")}, nil
	}
	return append(paths, cells...), nil
}

// requiredPaths checks each selected deployment or rollback path and records unavailable results as incomplete.
func requiredPaths(required []string, matrix *MatrixReport) ([]protocol.Finding, error) {
	var checks []protocol.Finding
	paths := map[string]bool{}
	for _, path := range required {
		if !protocol.ID(path) || paths[path] {
			return nil, errors.New("invalid or duplicate required path")
		}
		paths[path] = true
		outcome := Incomplete
		if matrix != nil && matrix.Paths[path] != "" {
			outcome = matrix.Paths[path]
		}
		checks = append(checks, Check("path."+path, outcome, "required-deployment-path"))
	}
	return checks, nil
}

// requiredCells checks named matrix obligations independently of path selection.
func requiredCells(required []string, matrix *MatrixReport) ([]protocol.Finding, error) {
	var checks []protocol.Finding
	cells := map[string]bool{}
	for _, cell := range required {
		parts := strings.Split(cell, ".")
		if len(parts) != 2 || !protocol.ID(parts[0]) || !protocol.ID(parts[1]) || cells[cell] {
			return nil, errors.New("invalid or duplicate required experiment cell")
		}
		cells[cell] = true
		outcome := Incomplete
		if matrix != nil && matrix.Cells[cell].Outcome != "" {
			outcome = matrix.Cells[cell].Outcome
		}
		checks = append(checks, Check("cell."+cell, outcome, "required-compatibility-cell"))
	}
	return checks, nil
}

// EvidenceFresh checks whether a timestamp is no later than now and within the permitted age in milliseconds.
func EvidenceFresh(captured string, now time.Time, interval int) bool {
	at, err := time.Parse(time.RFC3339Nano, captured)
	if err != nil || interval < 1 || at.After(now.Add(time.Second)) {
		return false
	}
	age := now.Sub(at)
	millis := age.Milliseconds()
	return millis < int64(interval) || millis == int64(interval) && age%time.Millisecond == 0
}

// valueTransition carries comparable before and after observations when both operands are known.
type valueTransition struct {
	before any
	after  any
	known  bool
}

// transitionValues projects the selected policy dimension while retaining uncertainty about unavailable operands.
func transitionValues(spec protocol.ObservationSpec, a, b protocol.Observation, dimension string) valueTransition {
	if a.State == "" || b.State == "" || a.State == "unavailable" || b.State == "unavailable" {
		return valueTransition{}
	}
	switch dimension {
	case "state":
		return valueTransition{a.State, b.State, true}
	case "source":
		if a.Source == "" || b.Source == "" || a.Provenance != "available" || b.Provenance != "available" {
			return valueTransition{}
		}
		return valueTransition{a.Source, b.Source, true}
	case "value":
		return observationTransition(spec, a, b)
	default:
		return valueTransition{}
	}
}

// observationTransition normalizes comparable effective values and preserves unknown or protected evidence.
func observationTransition(spec protocol.ObservationSpec, a, b protocol.Observation) valueTransition {
	if spec.Export == "presence" && a.State != "invalid" && b.State != "invalid" {
		return valueTransition{a.State != "missing", b.State != "missing", true}
	}
	if a.State == "present" && b.State == "present" {
		left, _ := protocol.Normalize(spec.Type, a.Value)
		right, _ := protocol.Normalize(spec.Type, b.Value)
		return valueTransition{left, right, true}
	}
	if a.State == b.State && (a.State == "missing" || a.State == "null") {
		return valueTransition{a.State, b.State, true}
	}
	return valueTransition{}
}

// transitions compares scoped observations against exact approvals and reports approved transitions that were never used.
func transitions(contract protocol.Contract, policy GatePolicy, left, right map[string]protocol.Observation, clock time.Time) ([]protocol.Finding, error) {
	indexed, err := indexApprovals(observationSpecs(contract), policy.Transitions, clock)
	if err != nil {
		return nil, err
	}
	var checks []protocol.Finding
	for _, spec := range contract.Observations {
		a, b := left[spec.ID], right[spec.ID]
		for _, dimension := range []string{"state", "value", "source"} {
			key := spec.ID + "." + dimension
			check, include := checkTransition(spec, a, b, dimension, key, indexed[key])
			if include {
				checks = append(checks, check)
			}
		}
	}
	return checks, nil
}

// observationSpecs indexes declarations by logical ID for comparisons across physical bindings.
func observationSpecs(contract protocol.Contract) map[string]protocol.ObservationSpec {
	specs := map[string]protocol.ObservationSpec{}
	for _, spec := range contract.Observations {
		specs[spec.ID] = spec
	}
	return specs
}

// indexApprovals validates policy scope, dimensions, expiry and uniqueness before matching evidence.
func indexApprovals(specs map[string]protocol.ObservationSpec, approvals []Transition, clock time.Time) (map[string]Transition, error) {
	indexed := map[string]Transition{}
	seen := map[string]bool{}
	for _, approval := range approvals {
		spec, found := specs[approval.Observation]
		key := approval.Observation + "." + approval.Dimension
		if !found || !protocol.ID(approval.ID) || seen[approval.ID] || indexed[key].ID != "" ||
			approval.Reason == "" || len(approval.Reason) > 512 {
			return nil, errors.New("invalid or overlapping transition approval")
		}
		if err := checkApprovalExpiry(approval.Expires, clock); err != nil {
			return nil, err
		}
		if _, _, err := approvalValues(spec, approval); err != nil {
			return nil, err
		}
		seen[approval.ID] = true
		indexed[key] = approval
	}
	return indexed, nil
}

// checkApprovalExpiry applies an approval's explicit RFC 3339 deadline to the gate clock.
func checkApprovalExpiry(expiry string, clock time.Time) error {
	if expiry == "" {
		return nil
	}
	expires, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil || !clock.Before(expires) {
		return errors.New("invalid or expired transition approval")
	}
	return nil
}

// checkTransition requires the prior and candidate evidence to match an approval at its declared dimension.
func checkTransition(spec protocol.ObservationSpec, a, b protocol.Observation, dimension, key string, approval Transition) (protocol.Finding, bool) {
	approved := approval.ID != ""
	values := transitionValues(spec, a, b, dimension)
	if !values.known {
		if approved || relevantTransition(dimension, a, b) {
			return Check(key, Incomplete, "transition-evidence-unavailable"), true
		}
		return protocol.Finding{}, false
	}
	if protocol.Equal(values.before, values.after) {
		if approved && approval.Required {
			return Check(approval.ID, Violation, "required-transition-unused"), true
		}
		return protocol.Finding{}, false
	}
	if !approved {
		return Check(key, Violation, "transition-not-approved"), true
	}
	from, to, _ := approvalValues(spec, approval)
	match := protocol.Equal(values.before, from) && protocol.Equal(values.after, to)
	return decide(approval.ID, match, Violation, "transition-does-not-match-approval"), true
}

// relevantTransition identifies dimensions with evidence worth checking for a release change.
func relevantTransition(dimension string, a, b protocol.Observation) bool {
	switch dimension {
	case "source":
		return a.Source != "" || b.Source != ""
	case "value":
		return a.State == b.State || a.State == "protected" || b.State == "protected"
	default:
		return true
	}
}

// approvalValues decodes policy operands in their declared dimension and normalizes typed values.
func approvalValues(spec protocol.ObservationSpec, approval Transition) (any, any, error) {
	kind := "identity"
	switch approval.Dimension {
	case "state", "source":
	case "value":
		switch spec.Export {
		case "presence":
			kind = "boolean"
		case "protected":
			return nil, nil, errors.New("protected value cannot be a transition approval")
		default:
			kind = spec.Type
		}
	default:
		return nil, nil, errors.New("unsupported transition dimension")
	}
	from, first := protocol.Normalize(kind, approval.From)
	to, second := protocol.Normalize(kind, approval.To)
	if first != nil || second != nil || protocol.Equal(from, to) {
		return nil, nil, errors.New("invalid exact transition values")
	}
	return from, to, nil
}

// compareInstances checks declared membership and selected observation equivalence against the candidate.
func compareInstances(contract protocol.Contract, policy GatePolicy, candidate protocol.Snapshot, snapshots []protocol.Snapshot,
	reference map[string]protocol.Observation, clock time.Time) ([]protocol.Finding, error) {
	expected, err := expectedInstances(policy.ExpectedInstances)
	if err != nil {
		return nil, err
	}
	specs := observationSpecs(contract)
	if err := validateEquivalence(policy.Equivalent, specs); err != nil {
		return nil, err
	}
	seen := map[string]bool{candidate.Instance: true}
	var checks []protocol.Finding
	for _, snapshot := range snapshots {
		if seen[snapshot.Instance] || snapshot.Release != candidate.Release {
			return nil, errors.New("incompatible or duplicate instance evidence")
		}
		instanceChecks, err := compareInstance(contract, policy, snapshot, reference, specs, clock)
		if err != nil {
			return nil, err
		}
		seen[snapshot.Instance] = true
		checks = append(checks, instanceChecks...)
	}
	return append(checks, membershipChecks(policy.ExpectedInstances, expected, seen)...), nil
}

// instancePrefix distinguishes fleet evidence findings from single-snapshot rule findings.
const instancePrefix = "instance."

// expectedInstances validates names and rejects duplicate assignments in the membership policy.
func expectedInstances(instances []string) (map[string]bool, error) {
	expected := map[string]bool{}
	for _, instance := range instances {
		if !protocol.ID(instance) || expected[instance] {
			return nil, errors.New("invalid or duplicate instance membership")
		}
		expected[instance] = true
	}
	return expected, nil
}

// validateEquivalence checks that every fleet comparison names a declared observation.
func validateEquivalence(equivalent []string, specs map[string]protocol.ObservationSpec) error {
	selected := map[string]bool{}
	for _, item := range equivalent {
		if specs[item].ID == "" || selected[item] {
			return errors.New("invalid or duplicate consistency observation")
		}
		selected[item] = true
	}
	return nil
}

// compareInstance requires a current compatible snapshot before checking its selected equivalence against the candidate.
func compareInstance(contract protocol.Contract, policy GatePolicy, snapshot protocol.Snapshot,
	reference map[string]protocol.Observation, specs map[string]protocol.ObservationSpec, clock time.Time) ([]protocol.Finding, error) {
	values, err := Snapshot(contract, snapshot)
	if err != nil {
		return nil, err
	}
	prefix := instancePrefix + snapshot.Instance
	checks := []protocol.Finding{decide(prefix, EvidenceFresh(snapshot.CapturedAt, clock, policy.MaxAgeMillis),
		Incomplete, "instance-evidence-stale")}
	permanent, err := Permanent(contract, snapshot)
	if err != nil {
		return nil, err
	}
	for _, check := range permanent.Checks {
		check.ID = prefix + "." + check.ID
		checks = append(checks, check)
	}
	for _, id := range policy.Equivalent {
		outcome, reason := Difference(specs[id], reference[id], values[id])
		checks = append(checks, Check(prefix+"."+id, outcome, reason))
	}
	return checks, nil
}

// membershipChecks distinguishes missing members from observations outside the declared fleet.
func membershipChecks(instances []string, expected, seen map[string]bool) []protocol.Finding {
	var checks []protocol.Finding
	for _, instance := range instances {
		if !seen[instance] {
			checks = append(checks, Check(instancePrefix+instance, Incomplete, "expected-instance-missing"))
		}
	}
	if len(instances) > 0 {
		for instance := range seen {
			if !expected[instance] {
				checks = append(checks, Check("instance-membership", Violation, "unexpected-instance"))
				break
			}
		}
	}
	return checks
}
