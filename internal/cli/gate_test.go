package cli

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Previous-release results and expired attempts cannot meet current candidate compatibility obligations.
func TestGateCompatibilityRequiresCurrentCandidateEvidence(t *testing.T) {
	contract := protocol.Contract{
		Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.BehaviorOnly,
		Assertions: []protocol.AssertionSpec{{ID: "route", Source: "structured", Required: true}},
		Matrix: &protocol.MatrixSpec{
			Artifacts: []protocol.Artifact{{ID: "old", Release: "previous"}, {ID: "new", Release: "candidate"}},
			Inputs:    []protocol.InputSet{{ID: "config"}},
			Budget:    protocol.Budget{MaxExperiments: 2, Attempts: 1, TimeoutMillis: 10, TotalMillis: 100},
			Paths: []protocol.Path{
				{ID: "upgrade", Cells: []string{"old.config", "new.config"}},
				{ID: "legacy", Cells: []string{"old.config"}},
			},
		},
	}
	plan, err := verify.Plan(contract)
	if err != nil {
		t.Fatal(err)
	}
	planID, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 2, 0, 0, 2, 0, time.UTC)
	directory := t.TempDir()
	planPath := writeGateFixture(t, directory, "plan", plan)
	results := make([]string, 0, len(plan.Cells))
	for _, cell := range plan.Cells {
		results = append(results, writeGateFixture(t, directory, cell.ID, protocol.Result{
			Header: protocol.Document("experimentResult"), Plan: planID, Cell: cell.ID,
			Artifact: cell.Artifact, Input: cell.Input, Attempt: cell.Artifact, Context: "lab",
			RecordedAt: clock.Add(-time.Second).Format(time.RFC3339Nano), Status: "completed",
			Assertions: []protocol.Assertion{{ID: "route", Outcome: "pass"}},
		}))
	}

	for _, trial := range []struct {
		name    string
		policy  verify.GatePolicy
		paths   []string
		want    string
		wantErr bool
	}{
		{"fresh upgrade", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Paths: []string{"upgrade"}, MaxAgeMillis: 2000},
			results, verify.Pass, false},
		{"stale evidence", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Paths: []string{"upgrade"}, MaxAgeMillis: 500},
			results, verify.Incomplete, false},
		{"legacy only", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Paths: []string{"legacy"}, MaxAgeMillis: 2000},
			results, "", true},
		{"required candidate cell", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Cells: []string{"new.config"}, MaxAgeMillis: 2000},
			results, verify.Pass, false},
		{"missing result file", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Paths: []string{"upgrade"}, MaxAgeMillis: 2000},
			[]string{filepath.Join(directory, "missing")}, "", true},
		{"duplicate evidence", verify.GatePolicy{Previous: "previous", Candidate: "candidate", Paths: []string{"upgrade"}, MaxAgeMillis: 2000},
			[]string{results[0], results[0]}, "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			report, err := gateCompatibility(contract, trial.policy, planPath, trial.paths, clock)
			if (err != nil) != trial.wantErr || report.Paths["upgrade"] != trial.want {
				t.Fatalf("unexpected compatibility outcome: %q, %v", report.Paths["upgrade"], err)
			}
		})
	}
}

// A fresh attempt and a valid association are insufficient when the bound
// configuration snapshot itself is outside the release evidence window.
func TestGateCompatibilityChecksFreshnessOfAssociatedSnapshots(t *testing.T) {
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.Combined,
		Assertions: []protocol.AssertionSpec{{ID: "route", Source: "structured", Required: true}},
		Rules:      []protocol.Rule{{ID: "lab-profile", Operator: "activeProfile", Value: json.RawMessage(`"lab"`)}},
		Matrix: &protocol.MatrixSpec{
			Artifacts: []protocol.Artifact{{ID: "app", Release: "candidate"}, {ID: "old", Release: "previous"}},
			Inputs:    []protocol.InputSet{{ID: "config"}},
			Budget:    protocol.Budget{MaxExperiments: 2, Attempts: 1, TimeoutMillis: 10, TotalMillis: 100},
		}}
	plan, err := verify.Plan(document)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 2, 0, 0, 20, 0, time.UTC)
	directory := t.TempDir()
	planPath := writeGateFixture(t, directory, "plan", plan)
	cell := plan.Cells[0]
	policy := verify.GatePolicy{Previous: "previous", Candidate: "candidate", Cells: []string{cell.ID}, MaxAgeMillis: 2000}
	for _, trial := range []struct {
		name string
		age  time.Duration
		want string
	}{
		{"fresh", time.Second, verify.Pass},
		{"stale", 3 * time.Second, verify.Incomplete},
		{"submillisecond outside window", 2*time.Second + time.Nanosecond, verify.Incomplete},
		{"future", -3 * time.Second, verify.Incomplete},
	} {
		t.Run(trial.name, func(t *testing.T) {
			evidence := protocol.Result{Header: protocol.Document("experimentResult"), Plan: digest, Cell: cell.ID,
				Artifact: cell.Artifact, Input: cell.Input, Attempt: "one", Context: "lab", Status: "completed",
				RecordedAt: clock.Add(-trial.age).Format(time.RFC3339Nano), Assertions: []protocol.Assertion{{ID: "route", Outcome: "pass"}},
				Snapshot: &protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Environment: "lab",
					Release: "candidate", Instance: "one", CapturePlan: cell.Capture, CapturedAt: clock.Add(-trial.age).Format(time.RFC3339Nano),
					ProfilesKnown: true, ActiveProfiles: []string{"lab"}}}
			association, err := protocol.AssociateSnapshot(evidence)
			if err != nil {
				t.Fatal(err)
			}
			evidence.SnapshotAssociation = association
			resultPath := writeGateFixture(t, t.TempDir(), "result", evidence)
			report, err := gateCompatibility(document, policy, planPath, []string{resultPath}, clock)
			if err != nil || report.Cells[cell.ID].Outcome != trial.want {
				t.Fatalf("got %q and %v, want %q", report.Cells[cell.ID].Outcome, err, trial.want)
			}
		})
	}
}

// writeGateFixture publishes the supplied test document for the CLI's actual bounded reader.
func writeGateFixture(t *testing.T, directory, name string, value any) string {
	t.Helper()
	path := filepath.Join(directory, name+".json")
	if err := protocol.Write(path, value); err != nil {
		t.Fatal(err)
	}
	return path
}
