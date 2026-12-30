package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Successful replay leaves the original release violation in the diagnosis.
// Resuming the same work directory must preserve that decision.
func TestDiagnosePreservesFailedGateThroughIsolationReplayAndResume(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux execution")
	}
	const canary = "synthetic-diagnosis-private"
	t.Setenv("CV_DIAGNOSE_EMPTY", "")
	t.Setenv("CV_DIAGNOSE_TOKEN", canary)
	directory := t.TempDir()
	document := simpleDiagnosisContract()
	contractPath := writeGateFixture(t, directory, "contract", document)
	runner := execution.Runner{Header: protocol.Document("trustedRunner"), Context: "fixture", Executable: "/bin/sh",
		Arguments: []string{"-c", `result=pass
if [ -n "$ROUTE" ]; then result=fail; fi
printf '{"kind":"behavioralResult","schemaVersion":1,"experiment":"%s","attempt":"%s","assertions":[{"id":"route","outcome":"%s"}]}\n' "$CONFIGVERITY_EXPERIMENT" "$CONFIGVERITY_ATTEMPT" "$result" > "$CONFIGVERITY_RESULT"`},
		Artifacts:       map[string]string{"previous": fixtureExecutable(t, "/bin/true"), "candidate": fixtureExecutable(t, "/bin/true")},
		Variables:       map[string]string{"empty": "CV_DIAGNOSE_EMPTY", "target": "CV_DIAGNOSE_TOKEN"},
		VariableTargets: map[string][]string{"ROUTE": {"empty", "target"}}}
	runnerPath := writeGateFixture(t, directory, "runner", runner)
	policyPath := writeGateFixture(t, directory, "policy", verify.GatePolicy{Header: protocol.Document("gatePolicy"),
		Application: "routing", Environment: "test", Previous: "previous", Candidate: "candidate",
		MaxAgeMillis: 60000, Cells: []string{"candidate.changed"}})
	work := filepath.Join(directory, "work")
	arguments := []string{"diagnose", contractPath, "--runner", runnerPath, "--work", work,
		"--policy", policyPath,
		"--cell", "candidate.changed", "--from-input", "base", "--replay"}
	first := runDiagnosisFixture(t, directory, "first", arguments, 1)
	if first.Outcome != verify.Violation || first.ReleaseGate == nil || first.ReleaseGate.Outcome != verify.Violation ||
		first.Isolation == nil || first.Isolation.Outcome != "verified_1_minimal" || first.Bundle != "bundle" ||
		first.Replay == nil || first.Replay.Outcome != "reproduced" {
		t.Fatalf("unexpected first diagnosis: %#v", first)
	}
	first.appendObservationMetadata("candidate.changed", "fixture", protocol.Snapshot{Release: "candidate", Instance: "one",
		Observations: []protocol.Observation{{ID: "route", State: "protected", Source: "environment"}}})
	verifyDiagnosisRenderings(t, directory, first)
	for _, path := range []string{filepath.Join(directory, "first.json"), filepath.Join(work, "bundle", "experiment.json")} {
		body, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(body), canary) {
			t.Fatalf("missing or sensitive diagnosis output: %v", err)
		}
	}
	resume := append(slices.Clone(arguments), "--resume", "--reuse-max-age", "1m")
	second := runDiagnosisFixture(t, directory, "resumed", resume, 1)
	if second.Bundle != first.Bundle || second.Replay == nil || second.Replay.Outcome != "reproduced" {
		t.Fatalf("resume lost reproduction: %#v", second)
	}
	stale := append(slices.Clone(resume), "--at", time.Now().Add(2*time.Minute).UTC().Format(time.RFC3339Nano))
	third := runDiagnosisFixture(t, directory, "stale", stale, 2)
	if third.ReleaseGate == nil || third.ReleaseGate.Outcome != verify.Incomplete || third.Isolation != nil {
		t.Fatalf("stale evidence entered diagnosis: %#v", third)
	}
	t.Setenv("CV_DIAGNOSE_TOKEN", "")
	matrixOnly := []string{"diagnose", contractPath, "--runner", runnerPath, "--work", filepath.Join(directory, "matrix-only")}
	fourth := runDiagnosisFixture(t, directory, "matrix-only", matrixOnly, 2)
	if fourth.Matrix == nil || fourth.Matrix.Outcome != verify.Pass || fourth.ReleaseGate != nil {
		t.Fatalf("matrix-only result implied a release decision: %#v", fourth)
	}
	t.Run("complete release evidence passes", func(t *testing.T) {
		fresh := []string{"diagnose", contractPath, "--runner", runnerPath, "--work", filepath.Join(directory, "passing-gate"),
			"--policy", policyPath}
		verifyPassingDiagnosis(t, runDiagnosisFixture(t, directory, "passing-gate", fresh, 0))
	})
	t.Run("corrupt bundle rejects replay", func(t *testing.T) {
		t.Setenv("CV_DIAGNOSE_TOKEN", canary)
		verifyCorruptDiagnosisBundleRejected(t, directory, work, resume)
	})
}

// verifyPassingDiagnosis checks a corrected candidate independently of the failing reproduction.
func verifyPassingDiagnosis(t *testing.T, report DiagnosisReport) {
	t.Helper()
	if report.Outcome != verify.Pass || report.ReleaseGate == nil || report.ReleaseGate.Outcome != verify.Pass || report.Isolation != nil {
		t.Fatalf("complete release evidence did not pass: %#v", report)
	}
}

// verifyCorruptDiagnosisBundleRejected exercises integrity checking on resume before any replay runs.
func verifyCorruptDiagnosisBundleRejected(t *testing.T, directory, work string, resume []string) {
	t.Helper()
	path := filepath.Join(work, "bundle", "experiment.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := runDiagnosisFixture(t, directory, "corrupt-bundle", resume, 1)
	if report.Outcome != verify.Violation || report.Isolation == nil || report.Isolation.Outcome != "verified_1_minimal" ||
		report.Bundle != "" || report.Replay != nil {
		t.Fatalf("corrupt bundle was accepted or invalidated the independent gate failure: %#v", report)
	}
}

// Authorized paths do not make incomplete or incompatible release evidence valid.
func TestDiagnosisRejectsInvalidAuthorizedGateEvidence(t *testing.T) {
	directory := t.TempDir()
	document := simpleDiagnosisContract()
	document.Mode = protocol.Combined
	document.Rules = []protocol.Rule{{ID: "production", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}
	policy := writeGateFixture(t, directory, "policy", verify.GatePolicy{Header: protocol.Document("gatePolicy"),
		Application: "routing", Environment: "test", Previous: "previous", Candidate: "candidate",
		MaxAgeMillis: 60000, Cells: []string{"candidate.changed"}})
	baseline := writeDiagnosisSnapshot(t, directory, document, "previous")
	candidate := writeDiagnosisSnapshot(t, directory, document, "candidate")
	missing := filepath.Join(directory, "missing.json")
	for name, options := range map[string]diagnosisOptions{
		"policy":    {policy: missing, baseline: baseline, candidate: candidate},
		"baseline":  {policy: policy, baseline: missing, candidate: candidate},
		"candidate": {policy: policy, baseline: baseline, candidate: missing},
		"instance":  {policy: policy, baseline: baseline, candidate: candidate, instances: []string{missing}},
		"clock":     {policy: policy, baseline: baseline, candidate: candidate, at: "tomorrow"},
	} {
		t.Run(name, func(t *testing.T) {
			gate, err := loadDiagnosisGate(document, options)
			if err == nil || gate != nil {
				t.Fatalf("invalid gate evidence was accepted: %#v", gate)
			}
		})
	}
}

// verifyDiagnosisRenderings checks both human views of a diagnosis alongside the structured report.
func verifyDiagnosisRenderings(t *testing.T, directory string, report DiagnosisReport) {
	t.Helper()
	for _, format := range []string{"terminal", "markdown"} {
		path := filepath.Join(directory, format)
		checkStatus(t, emitDiagnosis(path, format, report), 1)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"release-gate", "candidate.changed", "protected", "verified_1_minimal", "reproduced"} {
			if !strings.Contains(string(body), expected) {
				t.Errorf("%s report lacks %q", format, expected)
			}
		}
	}
}

// simpleDiagnosisContract builds the small contract shared by orchestration and projection cases.
func simpleDiagnosisContract() protocol.Contract {
	return protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "test", Mode: protocol.BehaviorOnly,
		Assertions: []protocol.AssertionSpec{{ID: "route", Source: "structured", Required: true}},
		Matrix: &protocol.MatrixSpec{
			Artifacts: []protocol.Artifact{{ID: "previous", Release: "previous"}, {ID: "candidate", Release: "candidate"}},
			Inputs: []protocol.InputSet{{ID: "base", Variables: map[string]string{"ROUTE": "empty"}},
				{ID: "changed", Variables: map[string]string{"ROUTE": "target"}}},
			Budget: protocol.Budget{MaxExperiments: 4, Attempts: 2, TimeoutMillis: 1000, TotalMillis: 4000},
		}}
}

// writeDiagnosisSnapshot sets the fixture's independent snapshot identity for gate tests.
func writeDiagnosisSnapshot(t *testing.T, directory string, document protocol.Contract, release string) string {
	t.Helper()
	capture, err := protocol.MakeCapture(document, release)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(capture)
	if err != nil {
		t.Fatal(err)
	}
	return writeGateFixture(t, directory, release, protocol.Snapshot{Header: protocol.Document("snapshot"),
		Application: document.Application, Environment: document.Environment, Release: release,
		Instance: "one", CapturePlan: digest, CapturedAt: time.Now().UTC().Format(time.RFC3339Nano)})
}

// runDiagnosisFixture drives the real command and reads its structured result for assertions.
func runDiagnosisFixture(t *testing.T, directory, name string, arguments []string, status int) DiagnosisReport {
	t.Helper()
	path := filepath.Join(directory, name+".json")
	_, err := executeCommand(context.Background(), append(slices.Clone(arguments), "--format", "json", "--output", path)...)
	checkStatus(t, err, status)
	report, err := protocol.Load[DiagnosisReport](path, "diagnosisReport")
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// Automatic targeting applies only when complete evidence identifies exactly one eligible failure.
func TestDiagnosisRejectsAmbiguousAndIncompleteFailureSelection(t *testing.T) {
	document := simpleDiagnosisContract()
	document.Rules = []protocol.Rule{{ID: "configuration"}}
	request := isolation.Request{Artifact: document.Matrix.Artifacts[1], Baseline: document.Matrix.Inputs[0],
		Budget: document.Matrix.Budget, Changes: []protocol.Change{{ID: "group", Actions: []protocol.Action{
			{Target: "ROUTE", Operation: "envChange", Reference: "target"},
		}}}}
	cell := verify.Report("cellReport", []protocol.Finding{verify.Check("assertion.route", verify.Violation, ""),
		verify.Check("configuration", verify.Violation, "")})
	if selectDiagnosisFailure(document, cell, &request) {
		t.Fatal("selected one of two undeclared alternatives")
	}
	request.Category, request.Target = "assertion", "route"
	if !selectDiagnosisFailure(document, cell, &request) {
		t.Fatal("did not select the explicit failed assertion")
	}
	cell.Checks = append(cell.Checks, verify.Check("execution", verify.Incomplete, ""))
	if selectDiagnosisFailure(document, cell, &request) {
		t.Fatal("used incomplete evidence as a diagnosis trigger")
	}
}

// Deriving change groups preserves the selected input's distinct additions, replacements and removals.
func TestDerivedDiagnosisChangesPreserveExplicitInputOperations(t *testing.T) {
	before := protocol.InputSet{ID: "base", Variables: map[string]string{"A": "old", "B": "on"}, Unset: []string{"C"},
		Files: map[string]string{"config": "file-one"}}
	after := protocol.InputSet{ID: "changed", Variables: map[string]string{"A": "new", "C": "on"}, Unset: []string{"B"},
		Files: map[string]string{"config": "file-two", "extra": "file-three"}}
	changes, err := deriveChanges(before, after)
	if err != nil {
		t.Fatal(err)
	}
	var operations []string
	for _, change := range changes {
		operations = append(operations, change.Actions[0].Operation)
	}
	if !slices.Equal(operations, []string{"envChange", "envRemove", "envAdd", "fileReplace", "fileAdd"}) {
		t.Fatalf("unexpected operation order: %v", operations)
	}
	document := simpleDiagnosisContract()
	artifact := document.Matrix.Artifacts[1]
	request := isolation.Request{Artifact: artifact, Baseline: before, Changes: changes, Budget: document.Matrix.Budget,
		Category: "assertion", Target: "route"}
	if err := validateDiagnosisRequest(document, request, artifact, after); err != nil {
		t.Fatal(err)
	}
	after.Unset = nil
	if err := validateDiagnosisRequest(document, request, artifact, after); err == nil {
		t.Fatal("converted explicit removal to implicit inheritance")
	}
	delete(after.Files, "config")
	if _, err := deriveChanges(before, after); err == nil {
		t.Fatal("derived an unsupported file removal")
	}
}

// A diagnosis validates invocation before using its private, exclusively owned workspace.
func TestDiagnosisChecksInvocationAndOwnsPrivateWorkDirectory(t *testing.T) {
	options := diagnosisOptions{runner: "runner.json", work: filepath.Join(t.TempDir(), "work")}
	invalid := []struct {
		format string
		apply  func(*diagnosisOptions)
	}{
		{"json", func(o *diagnosisOptions) { o.runner = "" }},
		{"json", func(o *diagnosisOptions) { o.resume = true }},
		{"json", func(o *diagnosisOptions) { o.at = "2026-12-02T00:00:00Z" }},
		{"json", func(o *diagnosisOptions) { o.from = "base" }},
		{"json", func(o *diagnosisOptions) { o.replay = true }},
		{"xml", func(_ *diagnosisOptions) {}},
	}
	for _, trial := range invalid {
		candidate := options
		trial.apply(&candidate)
		if candidate.validate(trial.format) == nil {
			t.Fatalf("accepted invalid command options: %#v", candidate)
		}
	}
	if _, err := openDiagnosisWork(options.work, true); err == nil {
		t.Fatal("resumed absent work directory")
	}
	closeWork, err := openDiagnosisWork(options.work, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openDiagnosisWork(options.work, false); err == nil {
		t.Fatal("overwrote work directory")
	}
	if _, err := openDiagnosisWork(options.work, true); err == nil {
		t.Fatal("resumed active work directory")
	}
	if err := closeWork(); err != nil {
		t.Fatal(err)
	}
}

// A supplied request must describe the selected artifact, changed input and eligible failure.
func TestRequestedDiagnosisChecksSelectedArtifactAndFailureIdentity(t *testing.T) {
	document := simpleDiagnosisContract()
	plan, err := verify.Plan(document)
	if err != nil {
		t.Fatal(err)
	}
	request := isolation.Request{Header: protocol.Document("isolationRequest"), Artifact: document.Matrix.Artifacts[1],
		Baseline: document.Matrix.Inputs[0], Budget: plan.Budget, Target: "route", Category: "assertion",
		Changes: []protocol.Change{{ID: "group", Actions: []protocol.Action{{Target: "ROUTE", Operation: "envChange", Reference: "target"}}}}}
	requestPath := writeGateFixture(t, t.TempDir(), "request", request)
	options := diagnosisOptions{cell: "candidate.changed", request: requestPath}
	if target, err := prepareDiagnosisTarget(document, plan, options, nil); err != nil || target.request.Changes[0].ID != "group" {
		t.Fatalf("lost explicit request: %v", err)
	}
	options.cell = "previous.changed"
	if _, err := prepareDiagnosisTarget(document, plan, options, nil); err == nil {
		t.Fatal("accepted request for another artifact")
	}
	options.cell = "candidate.changed"
	if _, err := prepareDiagnosisTarget(document, plan, options, &diagnosisGate{policy: verify.GatePolicy{Candidate: "previous"}}); err == nil {
		t.Fatal("accepted request for another gate candidate")
	}
	options.request, options.from, options.target = "", "base", "assertion:route"
	if target, err := prepareDiagnosisTarget(document, plan, options, nil); err != nil || target.request.Target != "route" {
		t.Fatalf("lost explicit failure selection: %v", err)
	}
	options.target = "unknown:route"
	if _, err := prepareDiagnosisTarget(document, plan, options, nil); err == nil {
		t.Fatal("accepted invalid failure category")
	}
}

// Diagnosis carries observation provenance without reprinting values from attempt evidence.
func TestDiagnosisProjectsObservationsWithoutValues(t *testing.T) {
	const canary = "synthetic-unpublished-observation"
	report := DiagnosisReport{}
	report.appendObservationMetadata("current.input", "trial", protocol.Snapshot{Release: "current", Instance: "one",
		Observations: []protocol.Observation{{ID: "route", State: "present", Source: "environment", Value: json.RawMessage(`"` + canary + `"`)}}})
	if len(report.Observations) != 1 || report.Observations[0].Observation.Value != nil ||
		report.Observations[0].Observation.Source != "environment" {
		t.Fatalf("unexpected observation projection: %#v", report.Observations)
	}
}
