package verify

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// Missing evidence for one check cannot change an independently confirmed violation to incomplete.
func TestViolationsSurviveIncompleteEvidence(t *testing.T) {
	contract := protocol.Contract{
		Header: protocol.Document("contract"), Application: "routing", Environment: "test", Mode: protocol.ConfigurationOnly,
		Observations: []protocol.ObservationSpec{
			{ID: "timeout", Kind: "binder", Type: "duration", Export: "value", Required: true, Bindings: map[string]string{"*": "routing.time"}},
			{ID: "secret", Kind: "environment", Type: "string", Export: "protected", Required: true, Bindings: map[string]string{"*": "routing.key"}},
		},
		Rules: []protocol.Rule{{ID: "bounded", Observation: "timeout", Operator: "max", Value: json.RawMessage(`"1s"`)}},
	}
	if err := protocol.ValidateContract(contract); err != nil {
		t.Fatal(err)
	}
	capture, err := protocol.MakeCapture(contract, "current")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(capture)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Release: "current",
		Environment: "test", Instance: "one", CapturePlan: digest, CapturedAt: "2026-12-02T00:00:00Z",
		Observations: []protocol.Observation{{ID: "timeout", Kind: "binder", Type: "duration", State: "present", Value: json.RawMessage(`"2s"`)}},
	}
	report, err := Permanent(contract, snapshot)
	if err != nil || report.Outcome != Violation || len(report.Checks) != 3 {
		t.Fatalf("unexpected report: %#v %v", report, err)
	}
}

// The protected state reports that a value was withheld. Matching protected
// states cannot establish equality of the underlying values.
func TestProtectedValuesDoNotCompareEqual(t *testing.T) {
	item := protocol.Observation{State: "protected"}
	if result, _ := Difference(protocol.ObservationSpec{Export: "protected"}, item, item); result != Incomplete {
		t.Fatalf("protected value comparison: %s", result)
	}
	if result, reason := Difference(protocol.ObservationSpec{Export: "presence"}, item, item); result != Pass || reason != "presence-equivalent" {
		t.Fatalf("presence comparison: %s %s", result, reason)
	}
}

// Expected two-by-two patterns exercise independent effects, interactions and unchanged evidence.
func TestAttributionClassifiesControlledChanges(t *testing.T) {
	tests := []struct {
		values []any
		want   string
	}{
		{[]any{"a", "a", "a", "a"}, "unchanged"},
		{[]any{"a", "a", "b", "b"}, "version_associated"},
		{[]any{"a", "b", "a", "b"}, "input_associated"},
		{[]any{"a", "b", "c", "d"}, "both_associated"},
		{[]any{"a", "a", "a", "b"}, "interaction"},
	}
	for _, trial := range tests {
		if got := attributionPattern(trial.values); got != trial.want {
			t.Errorf("%v classified as %s, expected %s", trial.values, got, trial.want)
		}
	}
}

// The release policy cannot pass when a required compatibility cell has no verified result.
func TestReleaseGateRequiresDeclaredCellEvidence(t *testing.T) {
	contract := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "test", Mode: protocol.ConfigurationOnly,
		Rules: []protocol.Rule{{ID: "production", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}}
	makeSnapshot := func(release string) protocol.Snapshot {
		plan, err := protocol.MakeCapture(contract, release)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := protocol.Digest(plan)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.Snapshot{Header: protocol.Document("snapshot"), Application: contract.Application,
			Environment: contract.Environment, Release: release, Instance: "instance", CapturePlan: digest,
			CapturedAt: "2026-12-02T00:00:00Z", ProfilesKnown: true, ActiveProfiles: []string{"production"}}
	}
	before, after := makeSnapshot("previous"), makeSnapshot("candidate")
	policy := GatePolicy{Application: contract.Application, Environment: contract.Environment,
		Previous: before.Release, Candidate: after.Release, MaxAgeMillis: 10000, Cells: []string{"candidate.bridge"}}
	clock := time.Date(2026, 12, 2, 0, 0, 1, 0, time.UTC)
	report, err := Gate(contract, policy, before, after, nil, nil, clock)
	if err != nil || report.Outcome != Incomplete {
		t.Fatalf("gate accepted a missing cell: %#v %v", report, err)
	}
	matrix := &MatrixReport{Cells: map[string]protocol.Findings{"candidate.bridge": {Outcome: Pass}}}
	report, err = Gate(contract, policy, before, after, nil, matrix, clock)
	if err != nil || report.Outcome != Pass {
		t.Fatalf("gate rejected a compatible cell: %#v %v", report, err)
	}
}
