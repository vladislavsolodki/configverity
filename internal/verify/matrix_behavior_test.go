package verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

const (
	// baselineCell pairs the old artifact with its baseline input.
	baselineCell = "old.base"
	// proposedCell pairs the new artifact with the changed input.
	proposedCell = "new.change"
	// windowID selects the typed runtime duration.
	windowID = "window"
	// routeID selects the route assertion across the matrix.
	routeID = "route"
)

// A controlled two-axis matrix distinguishes version and input effects and evaluates sensitivity links.
func TestMatrixAttributesObservedChangesAndScoresSensitivity(t *testing.T) {
	contract := matrixContract()
	contract.Matrix.Attribution = []protocol.Attribution{{
		ID: "upgrade", PreviousBaseline: baselineCell, PreviousCandidate: "old.change",
		CandidateBaseline: "new.base", CandidateChanged: proposedCell,
	}}
	contract.Matrix.Sensitivities = []protocol.Sensitivity{
		{ID: "change", Before: baselineCell, After: proposedCell, Observation: windowID, Operator: "changed"},
		{ID: "expected", Before: baselineCell, After: proposedCell, Observation: windowID, Operator: "equals", Value: json.RawMessage(`"2s"`)},
		{ID: "unbroken", Before: baselineCell, After: "new.base", Assertion: routeID, Operator: "assertion"},
		{ID: "broken", Before: baselineCell, After: proposedCell, Assertion: routeID, Operator: "assertion"},
		{ID: "bounded", Before: baselineCell, After: proposedCell, Operator: "permanent"},
	}
	plan, results := completeMatrix(t, contract)
	report := reportFor(t, contract, plan, results)
	expectAttribution(t, report, "interaction")
	expectChecks(t, report.Sensitivity, map[string]string{
		"change": Pass, "expected": Pass, "unbroken": Pass, "broken": Violation, "bounded": Pass,
	})
	for i := range results {
		if results[i].Cell == proposedCell {
			results[i].Assertions = nil
			results[i].Snapshot.Observations = nil
		}
	}
	associateModeFixtures(t, contract.Mode, results)
	report = reportFor(t, contract, plan, results)
	expectAttribution(t, report, "inconclusive")
	expectChecks(t, report.Sensitivity, map[string]string{
		"change": Incomplete, "expected": Incomplete, "unbroken": Pass, "broken": Incomplete, "bounded": Incomplete,
	})
	results[0].Context = "other-context"
	associateModeFixtures(t, contract.Mode, results)
	report = reportFor(t, contract, plan, results)
	expectAttribution(t, report, "inconclusive")
}

// expectAttribution checks the grid's classification without relying on report ordering.
func expectAttribution(t *testing.T, report MatrixReport, want string) {
	t.Helper()
	got := report.Attribution["upgrade"]
	if got[windowID] != want || got["assertion."+routeID] != want {
		t.Fatalf("unexpected attribution: %#v", got)
	}
}

// expectChecks matches the declared outcome for each selected finding ID.
func expectChecks(t *testing.T, checks []protocol.Finding, expected map[string]string) {
	t.Helper()
	seen := map[string]string{}
	for _, check := range checks {
		seen[check.ID] = check.Outcome
	}
	for id, want := range expected {
		if seen[id] != want {
			t.Errorf("%s: got %s, expected %s (%#v)", id, seen[id], want, checks)
		}
	}
}

// Malformed matrix relationships and identities are rejected before a plan can be emitted.
func TestPlanRejectsInvalidOrContradictoryMatrixDeclarations(t *testing.T) {
	for _, trial := range invalidMatrixTrials() {
		t.Run(trial.name, func(t *testing.T) {
			contract := matrixContract()
			trial.change(&contract)
			if _, err := Plan(contract); err == nil {
				t.Fatal("invalid matrix accepted")
			}
		})
	}
}

// matrixTrial describes a targeted mutation of the otherwise valid matrix declaration.
type matrixTrial struct {
	name   string
	change func(*protocol.Contract)
}

// invalidMatrixTrials enumerates matrix declarations that fail the plan boundary checks.
func invalidMatrixTrials() []matrixTrial {
	invalidSensitivity := func(operator string) func(*protocol.Contract) {
		return func(c *protocol.Contract) {
			c.Matrix.Sensitivities = []protocol.Sensitivity{{
				ID: "bad", Before: baselineCell, After: proposedCell, Observation: "missing", Operator: operator,
			}}
		}
	}
	return []matrixTrial{
		{"missing matrix", func(c *protocol.Contract) { c.Matrix = nil }},
		{"missing expectations", func(c *protocol.Contract) { c.Observations, c.Assertions, c.Rules = nil, nil, nil }},
		{"invalid budget", func(c *protocol.Contract) { c.Matrix.Budget.Attempts = 0 }},
		{"budget exceeded", func(c *protocol.Contract) { c.Matrix.Budget.MaxExperiments = 3 }},
		{"duplicate optional", func(c *protocol.Contract) { c.Matrix.Optional = []string{baselineCell, baselineCell} }},
		{"unplanned optional", func(c *protocol.Contract) { c.Matrix.Optional = []string{"unknown.cell"} }},
		{"invalid artifact", func(c *protocol.Contract) { c.Matrix.Artifacts[0].Digest = "bad" }},
		{"duplicate input", func(c *protocol.Contract) { c.Matrix.Inputs[1] = c.Matrix.Inputs[0] }},
		{"invalid input", func(c *protocol.Contract) { c.Matrix.Inputs[0].ID = "reserved.input" }},
		{"invalid environment variable", func(c *protocol.Contract) {
			c.Matrix.Inputs[0].Variables = map[string]string{"CONFIGVERITY_RESERVED": "fixture"}
		}},
		{"overlapping input changes", func(c *protocol.Contract) {
			c.Matrix.Inputs[0].Variables = map[string]string{"MODE": "fixture"}
			c.Matrix.Inputs[0].Unset = []string{"MODE"}
		}},
		{"invalid file name", func(c *protocol.Contract) { c.Matrix.Inputs[0].Files = map[string]string{"..": "fixture"} }},
		{"unplanned path", func(c *protocol.Contract) {
			c.Matrix.Paths = []protocol.Path{{ID: "bad", Cells: []string{"unknown.cell"}}}
		}},
		{"empty path", func(c *protocol.Contract) { c.Matrix.Paths = []protocol.Path{{ID: "bad"}} }},
		{"invalid attribution", func(c *protocol.Contract) { c.Matrix.Attribution = []protocol.Attribution{{ID: "bad"}} }},
		{"incomplete relation", func(c *protocol.Contract) { c.Matrix.Sensitivities = []protocol.Sensitivity{{ID: "bad"}} }},
		{"invalid observation sensitivity", invalidSensitivity("changed")},
		{"invalid typed sensitivity", invalidSensitivity("equals")},
		{"invalid assertion sensitivity", invalidSensitivity("assertion")},
		{"invalid permanent sensitivity", invalidSensitivity("permanent")},
		{"unsupported sensitivity", invalidSensitivity("unsupported")},
	}
}

// Independent attempts must agree, and evidence cannot be substituted across matrix identities.
func TestMatrixReportsAttemptDisagreementAndRejectsMismatchedEvidence(t *testing.T) {
	contract := matrixContract()
	contract.Matrix.Budget.Attempts = 2
	plan, results := completeMatrix(t, contract)
	initial := results[0]
	alternate := initial
	alternate.Attempt += "-repeat"
	alternate.Assertions = []protocol.Assertion{{ID: routeID, Outcome: "fail"}}
	pair := []protocol.Result{initial, alternate}
	associateModeFixtures(t, contract.Mode, pair)
	report := reportFor(t, contract, plan, pair)
	expectChecks(t, report.Cells[initial.Cell].Checks, map[string]string{
		"assertion." + routeID: Incomplete,
	})
	pair[1].Context = "another"
	associateModeFixtures(t, contract.Mode, pair)
	report = reportFor(t, contract, plan, pair)
	expectChecks(t, report.Cells[initial.Cell].Checks, map[string]string{"execution": Incomplete})
	testInvalidResults(t, contract, plan, initial)
}

// testInvalidResults changes evidence identity fields while keeping unrelated attempt contents valid.
func testInvalidResults(t *testing.T, contract protocol.Contract, plan protocol.Plan, valid protocol.Result) {
	t.Helper()
	for _, edit := range []func(*protocol.Result){
		func(r *protocol.Result) { r.RecordedAt = "invalid" },
		func(r *protocol.Result) { r.Artifact = "unknown" },
		func(r *protocol.Result) { r.Status = "unknown" },
		func(r *protocol.Result) { r.Assertions = append(r.Assertions, r.Assertions[0]) },
		func(r *protocol.Result) {
			snapshot := *r.Snapshot
			snapshot.Release = "unknown"
			r.Snapshot = &snapshot
		},
		func(r *protocol.Result) {
			snapshot := *r.Snapshot
			snapshot.Instance = ""
			r.Snapshot = &snapshot
		},
	} {
		result := valid
		edit(&result)
		if _, err := ReportMatrix(contract, plan, []protocol.Result{result}); err == nil {
			t.Errorf("accepted invalid result %#v", result)
		}
	}
}

// Startup failures and required missing snapshots remain visible even when the remaining evidence passes.
func TestMatrixMakesStartupFailuresAndMissingSnapshotsVisible(t *testing.T) {
	contract := matrixContract()
	plan, results := completeMatrix(t, contract)
	failed, timedOut := results[0], results[1]
	failed.Status = "startupFailure"
	timedOut.Status, timedOut.Snapshot, timedOut.SnapshotAssociation = "timeout", nil, ""
	attempts := []protocol.Result{failed, timedOut}
	associateModeFixtures(t, contract.Mode, attempts[:1])
	report := reportFor(t, contract, plan, attempts)
	expectChecks(t, report.Cells[failed.Cell].Checks, map[string]string{"execution.startup": Violation})
	expectChecks(t, report.Cells[timedOut.Cell].Checks, map[string]string{"execution": Incomplete, "snapshot": Incomplete})
	plan.Application = "unrelated"
	if err := VerifyPlan(contract, plan); err == nil {
		t.Fatal("accepted a different plan")
	}
}

// matrixContract declares two releases, two inputs and a bounded set of experiment relationships.
func matrixContract() protocol.Contract {
	return protocol.Contract{
		Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.Combined,
		Observations: []protocol.ObservationSpec{{ID: windowID, Kind: "binder", Type: "duration", Export: "value",
			Required: true, Bindings: map[string]string{"*": "routing.window"}}},
		Rules:      []protocol.Rule{{ID: "bounded-window", Observation: windowID, Operator: "max", Value: json.RawMessage(`"3s"`)}},
		Assertions: []protocol.AssertionSpec{{ID: routeID, Source: "structured", Required: true}},
		Matrix: &protocol.MatrixSpec{
			Artifacts: []protocol.Artifact{{ID: "old", Release: "previous"}, {ID: "new", Release: "current"}},
			Inputs:    []protocol.InputSet{{ID: "base"}, {ID: "change"}},
			Budget:    protocol.Budget{MaxExperiments: 4, Attempts: 1, TimeoutMillis: 100, TotalMillis: 1000},
		},
	}
}

// completeMatrix produces compatible synthetic evidence for each declared attempt slot.
func completeMatrix(t *testing.T, contract protocol.Contract) (protocol.Plan, []protocol.Result) {
	t.Helper()
	plan, err := Plan(contract)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	var results []protocol.Result
	for _, cell := range plan.Cells {
		release, value, outcome := "previous", `"1s"`, "pass"
		if strings.HasPrefix(cell.ID, "new.") {
			release = "current"
		}
		if cell.ID == proposedCell {
			value, outcome = `"2s"`, "fail"
		}
		snapshot := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: contract.Application,
			Environment: contract.Environment, Instance: "lab-runner", Release: release, CapturePlan: cell.Capture,
			CapturedAt: "2026-01-01T00:00:00Z", Observations: []protocol.Observation{{
				ID: windowID, Kind: "binder", Type: "duration", State: "present", Value: json.RawMessage(value),
			}}}
		results = append(results, protocol.Result{Header: protocol.Document("experimentResult"), Plan: digest, Cell: cell.ID,
			Artifact: cell.Artifact, Input: cell.Input, Attempt: cell.ID, Context: "test", RecordedAt: snapshot.CapturedAt,
			Status: "completed", Snapshot: &snapshot, Assertions: []protocol.Assertion{{ID: routeID, Outcome: outcome}}})
	}
	associateModeFixtures(t, contract.Mode, results)
	return plan, results
}

// reportFor applies the real matrix verifier to the supplied plan and fixture results.
func reportFor(t *testing.T, contract protocol.Contract, plan protocol.Plan, results []protocol.Result) MatrixReport {
	t.Helper()
	report, err := ReportMatrix(contract, plan, results)
	if err != nil {
		t.Fatal(err)
	}
	return report
}
