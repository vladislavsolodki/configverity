package verify

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// Approved transitions apply only within their declared scope and lifetime and must match the observed change.
func TestGateChecksApprovalExpiryScopeAndRequiredUse(t *testing.T) {
	contract, before, after, policy, clock := gateFixture(t)
	approval := Transition{ID: "raise-window", Observation: windowID, Dimension: "value",
		From: json.RawMessage(`"1s"`), To: json.RawMessage(`"2s"`), Reason: "approved upgrade", Required: true}
	for _, trial := range []struct {
		name        string
		edit        func(*GatePolicy, *protocol.Snapshot)
		want        map[string]string
		expectError bool
	}{
		{"unapproved", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions = nil },
			map[string]string{"window.value": Violation}, false},
		{"approved", func(*GatePolicy, *protocol.Snapshot) {}, map[string]string{"raise-window": Pass}, false},
		{"unused", func(_ *GatePolicy, s *protocol.Snapshot) { s.Observations[0].Value = json.RawMessage(`"1s"`) },
			map[string]string{"raise-window": Violation}, false},
		{"valid expiry", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions[0].Expires = "2026-02-01T00:00:00Z" },
			map[string]string{"raise-window": Pass}, false},
		{"expired", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions[0].Expires = "2025-01-01T00:00:00Z" },
			nil, true},
		{"duplicate", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions = append(p.Transitions, approval) }, nil, true},
		{"invalid values", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions[0].To = json.RawMessage(`"1s"`) }, nil, true},
		{"invalid dimension", func(p *GatePolicy, _ *protocol.Snapshot) { p.Transitions[0].Dimension = "unknown" }, nil, true},
		{"wrong application", func(p *GatePolicy, _ *protocol.Snapshot) { p.Application = "unrelated" }, nil, true},
		{"unknown instance", func(p *GatePolicy, _ *protocol.Snapshot) { p.ExpectedInstances = []string{"other"} },
			map[string]string{"instance-membership": Violation, "instance.other": Incomplete}, false},
		{"duplicate instance name", func(p *GatePolicy, _ *protocol.Snapshot) { p.ExpectedInstances = []string{"primary", "primary"} }, nil, true},
		{"unknown consistency observation", func(p *GatePolicy, _ *protocol.Snapshot) { p.Equivalent = []string{"unrelated"} }, nil, true},
		{"incomplete evidence", func(_ *GatePolicy, s *protocol.Snapshot) {
			s.Observations[0].State, s.Observations[0].Value = "unavailable", nil
		},
			map[string]string{"window.value": Incomplete}, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			config := policy
			config.Transitions = []Transition{approval}
			candidate := after
			candidate.Observations = append([]protocol.Observation{}, after.Observations...)
			trial.edit(&config, &candidate)
			report, err := Gate(contract, config, before, candidate, nil, nil, clock)
			if (err != nil) != trial.expectError {
				t.Fatalf("unexpected gate error: %v", err)
			}
			expectChecks(t, report.Checks, trial.want)
		})
	}
}

// A gate can compare safe source and presence metadata without access to protected values.
func TestGateComparesSourceAndPresenceWithoutSecretValues(t *testing.T) {
	contract := matrixContract()
	contract.Assertions, contract.Rules, contract.Matrix = nil, nil, nil
	contract.Observations[0].Export = "presence"
	before := gateSnapshot(t, contract, "previous", "missing", "")
	after := gateSnapshot(t, contract, "current", "protected", "")
	before.Observations[0].Source, before.Observations[0].Provenance = "packaged", "available"
	after.Observations[0].Source, after.Observations[0].Provenance = "systemProperties", "available"
	policy := GatePolicy{Application: contract.Application, Environment: contract.Environment, Previous: before.Release,
		Candidate: after.Release, MaxAgeMillis: 10000,
		Transitions: []Transition{
			{ID: "state", Observation: windowID, Dimension: "state", From: json.RawMessage(`"missing"`), To: json.RawMessage(`"protected"`), Reason: "expected"},
			{ID: "presence", Observation: windowID, Dimension: "value", From: json.RawMessage("false"), To: json.RawMessage("true"), Reason: "expected"},
			{ID: "source", Observation: windowID, Dimension: "source", From: json.RawMessage(`"packaged"`), To: json.RawMessage(`"systemProperties"`), Reason: "expected"},
		}}
	report, err := Gate(contract, policy, before, after, nil, nil, gateClock())
	if err != nil || report.Outcome != Pass {
		t.Fatalf("approved presence change rejected: %#v %v", report, err)
	}
	after.Observations[0].Provenance = "partial"
	report, err = Gate(contract, policy, before, after, nil, nil, gateClock())
	if err != nil || report.Outcome != Incomplete {
		t.Fatalf("unverified source was accepted: %#v %v", report, err)
	}
}

// A passing cell cannot stand in for every step of a required deployment or
// rollback path. The gate requires evidence for the paths selected by policy.
func TestGateRequiresDeclaredCompatibilityPaths(t *testing.T) {
	contract, before, after, policy, clock := gateFixture(t)
	contract.Assertions = []protocol.AssertionSpec{{ID: routeID, Required: true, Source: "structured"}}
	unscoped, err := Gate(contract, policy, before, after, nil, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	expectChecks(t, unscoped.Checks, map[string]string{"behavior": Incomplete})
	policy.Paths = []string{"bridge"}
	report, err := Gate(contract, policy, before, after, nil, &MatrixReport{Paths: map[string]string{"bridge": Pass}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	expectChecks(t, report.Checks, map[string]string{"path.bridge": Pass})
	policy.Paths = append(policy.Paths, policy.Paths[0])
	if _, err := Gate(contract, policy, before, after, nil, nil, clock); err == nil {
		t.Fatal("duplicate required path accepted")
	}
}

// gateFixture constructs related contract, release policy and snapshot evidence for gate cases.
func gateFixture(t *testing.T) (protocol.Contract, protocol.Snapshot, protocol.Snapshot, GatePolicy, time.Time) {
	t.Helper()
	contract := matrixContract()
	contract.Matrix, contract.Assertions = nil, nil
	before := gateSnapshot(t, contract, "previous", "present", `"1s"`)
	after := gateSnapshot(t, contract, "current", "present", `"2s"`)
	policy := GatePolicy{Application: contract.Application, Environment: contract.Environment,
		Previous: before.Release, Candidate: after.Release, MaxAgeMillis: 10000}
	return contract, before, after, policy, gateClock()
}

// gateClock fixes policy time so expiry and evidence age are deterministic in tests.
func gateClock() time.Time {
	return time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)
}

// gateSnapshot builds a release-specific capture with the expected instance scope.
func gateSnapshot(t *testing.T, contract protocol.Contract, release, state, value string) protocol.Snapshot {
	t.Helper()
	capture, err := protocol.MakeCapture(contract, release)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := protocol.Digest(capture)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Snapshot{Header: protocol.Document("snapshot"), Application: contract.Application,
		Environment: contract.Environment, Instance: "primary", Release: release,
		CapturePlan: identity, CapturedAt: "2026-01-01T00:00:00Z", Observations: []protocol.Observation{{
			ID: windowID, Kind: "binder", Type: "duration", State: state, Value: json.RawMessage(value),
		}}}
}
