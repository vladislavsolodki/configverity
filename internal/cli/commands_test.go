package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// executeCommand creates an isolated command tree so flags and output do not leak across cases.
func executeCommand(ctx context.Context, args ...string) (string, error) {
	command := Root()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs(args)
	err := command.ExecuteContext(ctx)
	return output.String(), err
}

// Covers the public validate command's supported document kinds and rejected inputs.
func TestValidateRecognizesEachSupportedDocument(t *testing.T) {
	directory := t.TempDir()
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.ConfigurationOnly,
		Rules: []protocol.Rule{{ID: "production", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}}
	plan, err := protocol.MakeCapture(document, "current")
	if err != nil {
		t.Fatal(err)
	}
	for _, trial := range []struct {
		kind  string
		value any
	}{
		{"contract", document},
		{"capturePlan", plan},
		{"snapshot", protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Release: "current",
			CapturePlan: "sha256:" + strings.Repeat("0", 64), Environment: "lab", Instance: "one",
			CapturedAt: "2026-12-02T00:00:00Z"}},
		{"behavioralResult", protocol.BehavioralResult{Header: protocol.Document("behavioralResult"),
			Assertions: []protocol.Assertion{{ID: "target", Outcome: "pass"}}}},
	} {
		t.Run(trial.kind, func(t *testing.T) {
			path := writeGateFixture(t, directory, trial.kind, trial.value)
			if output, err := executeCommand(context.Background(), "validate", "--kind", trial.kind, path); err != nil || output != "valid\n" {
				t.Fatalf("unexpected validation: %q %v", output, err)
			}
			if _, err := executeCommand(context.Background(), "validate", "--kind", trial.kind, path+".missing"); err == nil {
				t.Fatal("validated missing evidence")
			}
		})
	}
	if _, err := executeCommand(context.Background(), "validate", "--kind", "other", directory); err == nil {
		t.Fatal("accepted unknown kind")
	}
}

// An incomplete report, a confirmed violation and an invocation error retain their documented statuses.
func TestCommandErrorsPreserveVerificationAndDiagnosticStatuses(t *testing.T) {
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "missing")
	for _, args := range [][]string{
		{"prepare", missing, "current"}, {"explain", missing, missing, "target"},
		{"verify", missing, missing}, {"compare", missing, missing, missing},
		{"matrix", "plan", missing}, {"matrix", "verify", missing, missing},
		{"matrix", "run", missing, missing}, {"gate", missing, missing, missing, missing},
		{"isolate", missing, missing}, {"bundle", "create", missing, missing, missing, missing},
		{"replay", missing, "--release", "current"}, {"replay", missing},
		{"import", "actuator", missing, missing, missing},
	} {
		if _, err := executeCommand(ctx, args...); err == nil {
			t.Errorf("%v accepted invalid input", args)
		}
	}
	for _, trial := range []struct {
		outcome string
		code    int
	}{{"reproduced", 0}, {"not_reproduced", 1}, {"different_failure", 1}, {"execution_error", 2}} {
		path := filepath.Join(t.TempDir(), "replay.json")
		err := emitReplay(path, isolation.ReplayReport{Header: protocol.Document("replayReport"), Outcome: trial.outcome})
		checkStatus(t, err, trial.code)
		if err := emitReplay(path, isolation.ReplayReport{}); err == nil {
			t.Fatal("overwrote a replay report")
		}
	}
}

// checkStatus asserts the command result without depending on its report text.
func checkStatus(t *testing.T, err error, code int) {
	t.Helper()
	var actual resultStatus
	if code == 0 && err != nil || code > 0 && (!errors.As(err, &actual) || actual.code != code) {
		t.Fatalf("wanted exit code %d, got %v", code, err)
	}
}

// Stable report order and bounded output keep the command usable in CI and on rejected input.
func TestDeterministicReportsRejectUnsupportedAndOversizedOutput(t *testing.T) {
	directory := t.TempDir()
	report := verify.MatrixReport{Outcome: verify.Violation, Cells: map[string]protocol.Findings{
		"z.cell": {Outcome: verify.Violation}, "a.cell": {Outcome: verify.Pass}}, Paths: map[string]string{"upgrade": verify.Violation}}
	output := filepath.Join(directory, "matrix.md")
	checkStatus(t, emitMatrix(output, "markdown", report), 1)
	data, err := os.ReadFile(output)
	if err != nil || string(data) != "## ConfigVerity\n\nOutcome **violation**\n\n- `a.cell` **pass** cell\n- `z.cell` **violation** cell\n- `upgrade` **violation** path\n" {
		t.Fatalf("unexpected Markdown report: %q %v", data, err)
	}
	if err := emitMatrix(output, "json", report); err == nil {
		t.Fatal("overwrote existing matrix report")
	}
	findings := protocol.Findings{Outcome: verify.Incomplete}
	if err := emit(output, "csv", findings); err == nil {
		t.Fatal("accepted unknown report format")
	}
	findings.Checks = []protocol.Finding{{ID: strings.Repeat("x", protocol.DocumentLimit), Outcome: verify.Incomplete}}
	if err := emit(output, "terminal", findings); err == nil {
		t.Fatal("wrote an oversized report")
	}
}

// Provenance remains available for a matching observation without returning its private value.
func TestExplainProjectsProvenanceAndRejectsMismatchedEvidence(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.ConfigurationOnly,
		Observations: []protocol.ObservationSpec{
			{ID: "target", Kind: "binder", Type: "string", Export: "value", Required: true, Bindings: map[string]string{"*": "routing.target"}},
		}}
	contractPath := writeGateFixture(t, directory, "contract", document)
	plan, err := protocol.MakeCapture(document, "current")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Environment: "lab",
		Instance: "one", Release: "current", CapturePlan: digest, CapturedAt: "2026-12-02T00:00:00Z",
		Observations: []protocol.Observation{{ID: "target", Kind: "binder", Type: "string", State: "present",
			Value: json.RawMessage(`"observation-value"`), Source: "environment", Provenance: "available"}}}
	evidence := writeGateFixture(t, directory, "evidence", snapshot)
	output := filepath.Join(directory, "explanation.json")
	if _, err := executeCommand(ctx, "explain", contractPath, evidence, "target", "--output", output); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(output)
	if err != nil || !bytes.Contains(content, []byte(`"environment"`)) || bytes.Contains(content, []byte("observation-value")) {
		t.Fatalf("unexpected provenance projection: %s %v", content, err)
	}
	snapshot.Environment = "another"
	wrong := writeGateFixture(t, directory, "wrong-snapshot", snapshot)
	missing := filepath.Join(directory, "missing")
	for _, args := range [][]string{
		{"explain", contractPath, missing, "target"}, {"explain", contractPath, wrong, "target"},
		{"explain", contractPath, evidence, "unknown"}, {"verify", contractPath, missing},
		{"verify", contractPath, wrong}, {"compare", contractPath, missing, evidence},
		{"compare", contractPath, evidence, missing}, {"compare", contractPath, evidence, wrong},
		{"matrix", "plan", contractPath}, {"matrix", "verify", contractPath, missing},
	} {
		if _, err := executeCommand(ctx, args...); err == nil {
			t.Errorf("%v accepted incompatible evidence", args)
		}
	}
}

// A partial evidence set and invalid clock are rejected at the command boundary.
func TestReleaseGateRequiresCompleteInputsAndExplicitClock(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.ConfigurationOnly,
		Rules: []protocol.Rule{{ID: "production", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}}
	contractPath := writeGateFixture(t, directory, "contract", document)
	policy := writeGateFixture(t, directory, "policy", verify.GatePolicy{Header: protocol.Document("gatePolicy"),
		Application: "routing", Environment: "lab", Previous: "previous", Candidate: "current", MaxAgeMillis: 10000})
	before := writeGateFixture(t, directory, "before", protocol.Snapshot{Header: protocol.Document("snapshot")})
	after := writeGateFixture(t, directory, "after", protocol.Snapshot{Header: protocol.Document("snapshot")})
	missing := filepath.Join(directory, "missing")
	for _, trial := range []struct {
		args []string
		want string
	}{
		{[]string{missing, before, after}, "read"},
		{[]string{policy, missing, after}, "read"},
		{[]string{policy, before, missing}, "read"},
		{[]string{policy, before, after, "--instance", missing}, "read"},
		{[]string{policy, before, after}, "valid explicit verification clock"},
		{[]string{policy, before, after, "--at=2026-12-02T00:00:01Z", "--result", missing}, "require their plan"},
	} {
		_, err := executeCommand(ctx, append([]string{"gate", contractPath}, trial.args...)...)
		if err == nil || !strings.Contains(err.Error(), trial.want) {
			t.Errorf("%v returned %v, wanted %q", trial.args, err, trial.want)
		}
	}
}

func fixtureExecutable(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// Fresh results from the same runner and plan can be reused; stale or mismatched attempts cannot.
func TestMatrixResumeUsesOnlyFreshMatchingEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the trusted Linux runner")
	}
	directory := t.TempDir()
	ctx := context.Background()
	exit := 0
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.BehaviorOnly,
		Assertions: []protocol.AssertionSpec{{ID: "target", Source: "exit", Required: true, Exit: &exit}},
		Matrix: &protocol.MatrixSpec{Artifacts: []protocol.Artifact{{ID: "app", Release: "current"}},
			Inputs: []protocol.InputSet{{ID: "config"}},
			Budget: protocol.Budget{MaxExperiments: 1, Attempts: 1, TimeoutMillis: 1000, TotalMillis: 2000}}}
	plan, err := verify.Plan(document)
	if err != nil {
		t.Fatal(err)
	}
	truePath := fixtureExecutable(t, "/bin/true")
	runner := execution.Runner{Header: protocol.Document("trustedRunner"), Context: "lab", Executable: truePath,
		Artifacts: map[string]string{"app": truePath}}
	contractPath := writeGateFixture(t, directory, "contract", document)
	planPath := writeGateFixture(t, directory, "plan", plan)
	runnerPath := writeGateFixture(t, directory, "runner", runner)
	results := filepath.Join(directory, "results")
	args := []string{"matrix", "run", contractPath, planPath, "--runner", runnerPath, "--results", results}
	if _, err := executeCommand(ctx, args...); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(results, "app.config.001.json")
	result, err := protocol.Load[protocol.Result](path, "experimentResult")
	if err != nil || result.Status != "completed" {
		t.Fatalf("matrix did not produce completed evidence: %#v %v", result, err)
	}
	if _, err := executeCommand(ctx, args...); err == nil {
		t.Fatal("overwrote existing results")
	}
	if _, err := executeCommand(ctx, append(args, "--resume")...); err == nil {
		t.Fatal("resumed without a freshness policy")
	}
	alias := filepath.Join(directory, "results-alias")
	if err := os.Symlink(results, alias); err != nil {
		t.Fatal(err)
	}
	if err := executeMatrix(ctx, document, plan, runner, alias, true, time.Minute); err == nil {
		t.Fatal("resumed through a symbolic link")
	}
	if _, err := executeCommand(ctx, append(args, "--resume", "--reuse-max-age=1m")...); err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyReuse(document, plan, runner, plan.Cells[0], digest, path, time.Nanosecond); err == nil {
		t.Fatal("reused expired evidence")
	}
	other := runner
	other.Context = "other"
	if err := verifyReuse(document, plan, other, plan.Cells[0], digest, path, time.Minute); err == nil {
		t.Fatal("reused mismatched evidence")
	}
	if err := os.Mkdir(filepath.Join(results, ".running"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCommand(ctx, append(args, "--resume", "--reuse-max-age=1m")...); err == nil {
		t.Fatal("ignored another execution's lock")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := executeMatrix(canceled, document, plan, runner, filepath.Join(directory, "canceled"), false, 0); err == nil {
		t.Fatal("reported success for a canceled matrix")
	}
	timed := plan
	timed.Budget.TimeoutMillis = 50
	runner.Executable, runner.Arguments = "/bin/sleep", []string{"2"}
	timeoutDirectory := filepath.Join(directory, "timeout")
	if err := executeMatrix(ctx, document, timed, runner, timeoutDirectory, false, 0); err == nil {
		t.Fatal("reported success for a timed-out attempt")
	}
	entries, err := os.ReadDir(timeoutDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("timed-out attempt left reusable evidence or lock: %v %v", entries, err)
	}
}
