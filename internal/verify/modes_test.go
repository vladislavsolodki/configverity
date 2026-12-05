package verify

import (
	"slices"
	"testing"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// In both modes that require configuration, a matching snapshot must be
// associated with the specific attempt whose result supplies it.
func TestConfigurationModesBindSnapshotsToEachAttempt(t *testing.T) {
	for mode, want := range map[string]string{protocol.ConfigurationOnly: Pass, protocol.Combined: Violation} {
		t.Run(mode, func(t *testing.T) {
			contract := matrixContract()
			contract.Mode = mode
			if mode == protocol.ConfigurationOnly {
				contract.Assertions = nil
			}
			plan, results := completeMatrix(t, contract)
			report := reportFor(t, contract, plan, results)
			if report.Mode != mode || report.Cells[proposedCell].Outcome != want {
				t.Fatalf("unexpected result for selected evidence scope: %#v", report)
			}
			checkSnapshotSubstitutions(t, contract, plan, results)
		})
	}
}

// A result planned under one evidence mode cannot satisfy another mode's policy identity.
func TestMatrixPolicyRejectsEvidenceFromAnotherMode(t *testing.T) {
	combined := matrixContract()
	plan, results := completeMatrix(t, combined)
	configuration := combined
	configuration.Mode = protocol.ConfigurationOnly
	configuration.Assertions = nil
	other, err := Plan(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Policy == other.Policy || !slices.Equal(plan.Cells, other.Cells) {
		t.Fatal("changing the evidence mode must change policy identity while preserving identical captures")
	}
	if err := VerifyPlan(configuration, plan); err == nil {
		t.Fatal("accepted the plan for another evidence mode")
	}
	if _, err := ReportMatrix(configuration, other, results); err == nil {
		t.Fatal("accepted attempts recorded for another evidence mode")
	}

	results[0].Assertions = nil
	associateModeFixtures(t, combined.Mode, results[:1])
	report := reportFor(t, combined, plan, results)
	expectChecks(t, report.Cells[results[0].Cell].Checks, map[string]string{"assertion." + routeID: Incomplete})
}

// associateModeFixtures computes the real snapshot association for each fixture attempt.
func associateModeFixtures(t *testing.T, mode string, results []protocol.Result) {
	t.Helper()
	for index := range results {
		if mode == protocol.ConfigurationOnly {
			results[index].Assertions = nil
		}
		association, err := protocol.AssociateSnapshot(results[index])
		if err != nil {
			t.Fatal(err)
		}
		results[index].SnapshotAssociation = association
	}
}

// checkSnapshotSubstitutions tries replacing bound evidence while retaining the original attempt identity.
func checkSnapshotSubstitutions(t *testing.T, contract protocol.Contract, plan protocol.Plan, results []protocol.Result) {
	t.Helper()
	for _, trial := range []struct {
		name   string
		change func(*protocol.Result)
	}{
		{"missing association", func(r *protocol.Result) { r.SnapshotAssociation = "" }},
		{"result from a different attempt", func(r *protocol.Result) { r.Attempt = "other-attempt" }},
		{"snapshot from a different cell", func(r *protocol.Result) { r.Snapshot = results[1].Snapshot }},
		{"conflicting candidate release", func(r *protocol.Result) { r.Snapshot = results[len(results)-1].Snapshot }},
		{"stale snapshot", func(r *protocol.Result) { r.RecordedAt = "2026-01-02T00:00:00Z" }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			altered := slices.Clone(results)
			trial.change(&altered[0])
			if _, err := ReportMatrix(contract, plan, altered); err == nil {
				t.Fatal("matrix accepted incorrectly associated evidence")
			}
		})
	}
	missing := slices.Clone(results)
	missing[0].Snapshot, missing[0].SnapshotAssociation = nil, ""
	report := reportFor(t, contract, plan, missing)
	expectChecks(t, report.Cells[missing[0].Cell].Checks, map[string]string{"snapshot": Incomplete})
}
