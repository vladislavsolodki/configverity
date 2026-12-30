package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Starter files support a passing smoke matrix while leaving the release decision incomplete.
func TestInitWritesUsableTemplatesWithoutGrantingARelease(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	if _, err := executeCommand(t.Context(), "init"); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCommand(t.Context(), "validate", "configverity.yml"); err != nil {
		t.Fatal(err)
	}
	if _, err := execution.Load("runner.yml"); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCommand(t.Context(), "init"); err == nil {
		t.Fatal("starter files were overwritten")
	}
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux execution")
	}
	report := runDiagnosisFixture(t, directory, "initial", []string{"diagnose", "--contract", "configverity.yml", "--runner", "runner.yml"}, 2)
	if report.Mode != protocol.BehaviorOnly || report.Matrix == nil || report.Matrix.Outcome != verify.Pass || report.ReleaseGate != nil {
		t.Fatalf("starter contract did not exercise a behavior-only diagnostic: %#v", report)
	}
	info, err := os.Stat(report.Work)
	if err != nil || info.Mode().Perm() != 0o700 || !strings.HasPrefix(report.Work, ".configverity-") {
		t.Fatalf("invalid generated work directory %q: %v", report.Work, err)
	}
}

// A pre-existing authorization must survive init, and a failed pair must leave no new contract.
func TestInitPreservesExistingRunnerAndRollsBackStarterContract(t *testing.T) {
	t.Chdir(t.TempDir())
	const original = "existing runner"
	if err := os.WriteFile("runner.yml", []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeStarterFiles(); err == nil {
		t.Fatal("init accepted an existing runner")
	}
	if data, err := os.ReadFile("runner.yml"); err != nil || string(data) != original {
		t.Fatalf("existing runner changed: %v", err)
	}
	if _, err := os.Lstat("configverity.yml"); !os.IsNotExist(err) {
		t.Fatalf("failed init left a partial contract: %v", err)
	}
}

// Behavior-only release decisions require the independent policy and its assertion evidence.
func TestBehaviorDiagnosisSeparatesReleasePolicyFromRuntimeConfiguration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux execution")
	}
	t.Setenv("CV_MODE_BASELINE", "")
	t.Setenv("CV_MODE_CHANGED", "fails")
	directory := t.TempDir()
	document := simpleDiagnosisContract()
	document.Mode = protocol.BehaviorOnly
	document.Diagnosis = &protocol.DiagnosisSpec{Cell: "candidate.changed", FromInput: "base", Target: "assertion:route"}
	for index := range document.Matrix.Artifacts {
		document.Matrix.Artifacts[index].Release = ""
	}
	contractPath := writeGateFixture(t, directory, "contract", document)
	runner := execution.Runner{Header: protocol.Document("trustedRunner"), Context: "fixture", Executable: "/bin/sh",
		Arguments: []string{"-c", `result=pass
if [ -n "$ROUTE" ]; then result=fail; fi
printf '{"kind":"behavioralResult","schemaVersion":1,"experiment":"%s","attempt":"%s","assertions":[{"id":"route","outcome":"%s"}]}\n' "$CONFIGVERITY_EXPERIMENT" "$CONFIGVERITY_ATTEMPT" "$result" > "$CONFIGVERITY_RESULT"`},
		Artifacts:       map[string]string{"previous": fixtureExecutable(t, "/bin/true"), "candidate": fixtureExecutable(t, "/bin/true")},
		Variables:       map[string]string{"empty": "CV_MODE_BASELINE", "target": "CV_MODE_CHANGED"},
		VariableTargets: map[string][]string{"ROUTE": {"empty", "target"}}}
	runnerPath := writeGateFixture(t, directory, "runner", runner)
	policy := verify.GatePolicy{Header: protocol.Document("gatePolicy"), Application: "routing", Environment: "test",
		Previous: "previous", Candidate: "candidate", MaxAgeMillis: 60000, Cells: []string{"candidate.changed"}}
	policyPath := writeGateFixture(t, directory, "policy", policy)
	base := []string{"diagnose", "--contract", contractPath, "--runner", runnerPath, "--policy", policyPath}
	t.Run("contract selection needs authorization", func(t *testing.T) {
		report := runDiagnosisFixture(t, directory, "without-isolation", append(slices.Clone(base), "--work", filepath.Join(directory, "matrix")), 1)
		if report.Isolation != nil || report.ReleaseGate == nil || report.ReleaseGate.Outcome != verify.Violation || len(report.Observations) != 0 {
			t.Fatalf("unexpected behavior-only evidence: %#v", report)
		}
	})
	t.Run("authorized diagnosis preserves failure", func(t *testing.T) {
		args := append(slices.Clone(base), "--work", filepath.Join(directory, "authorized"), "--isolate", "--replay")
		report := runDiagnosisFixture(t, directory, "authorized", args, 1)
		if report.Isolation == nil || report.Isolation.Outcome != "verified_1_minimal" || report.Replay == nil || report.Replay.Outcome != "reproduced" {
			t.Fatalf("authorized diagnosis failed to reproduce: %#v", report)
		}
	})
	t.Run("fresh results can pass and stale results cannot", func(t *testing.T) {
		t.Setenv("CV_MODE_CHANGED", "")
		work := filepath.Join(directory, "fresh")
		fresh := append(slices.Clone(base), "--work", work)
		verifyPassingDiagnosis(t, runDiagnosisFixture(t, directory, "fresh", fresh, 0))
		now := time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339Nano)
		stale := append(slices.Clone(fresh), "--resume", "--reuse-max-age", "1m", "--at", now)
		report := runDiagnosisFixture(t, directory, "stale-behavior", stale, 2)
		if report.ReleaseGate == nil || report.ReleaseGate.Outcome != verify.Incomplete {
			t.Fatalf("stale behavior passed gate: %#v", report)
		}
	})
}

// Configuration commands reject contracts that authorize only behavioral evidence.
func TestBehaviorContractsRejectConfigurationOnlyOperations(t *testing.T) {
	directory := t.TempDir()
	document := simpleDiagnosisContract()
	document.Mode = protocol.BehaviorOnly
	contractPath := writeGateFixture(t, directory, "contract", document)
	snapshotPath := writeDiagnosisSnapshot(t, directory, document, "candidate")
	for _, arguments := range [][]string{
		{"prepare", contractPath, "candidate"},
		{"verify", contractPath, snapshotPath},
		{"compare", contractPath, snapshotPath, snapshotPath},
		{"explain", contractPath, snapshotPath, "setting"},
	} {
		t.Run(arguments[0], func(t *testing.T) {
			if _, err := executeCommand(t.Context(), arguments...); err == nil || !strings.Contains(err.Error(), "behavior-only") {
				t.Fatalf("behavior contract allowed a configuration operation: %v", err)
			}
		})
	}
}

// Conflicting invocation inputs must fail before an authorized runner can execute.
func TestBehaviorDiagnosisRejectsAmbiguousAuthorization(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := writeStarterFiles(); err != nil {
		t.Fatal(err)
	}
	base := []string{"diagnose", "--contract", "configverity.yml", "--runner", "runner.yml"}
	for _, trial := range []struct {
		arguments []string
		reason    string
	}{
		{[]string{"configverity.yml"}, "specify one contract"},
		{[]string{"--isolate"}, "requires a declared diagnosis"},
		{[]string{"--replay"}, "isolation requires a cell"},
		{[]string{"--baseline", "before.json", "--candidate", "after.json"}, "snapshots require a release policy"},
	} {
		if _, err := executeCommand(t.Context(), append(slices.Clone(base), trial.arguments...)...); err == nil || !strings.Contains(err.Error(), trial.reason) {
			t.Fatalf("expected %q for arguments %v, got %v", trial.reason, trial.arguments, err)
		}
	}
	paths, err := filepath.Glob(".configverity-*")
	if err != nil || len(paths) != 0 {
		t.Fatalf("invalid invocation created work: %v, %v", paths, err)
	}
}

// Omitting configuration evidence in behavior-only mode does not waive the required behavioral results.
func TestGateRejectsMissingBehaviorEvenWithoutSnapshots(t *testing.T) {
	directory := t.TempDir()
	document := simpleDiagnosisContract()
	document.Mode = protocol.BehaviorOnly
	contractPath := writeGateFixture(t, directory, "contract", document)
	policy := verify.GatePolicy{Header: protocol.Document("gatePolicy"), Application: "routing", Environment: "test",
		Previous: "previous", Candidate: "candidate", MaxAgeMillis: 60000, Cells: []string{"candidate.changed"}}
	policyPath := writeGateFixture(t, directory, "policy", policy)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := executeCommand(context.Background(), "gate", contractPath, policyPath, "--at", now, "--output", filepath.Join(directory, "result.json"))
	checkStatus(t, err, 2)
	policy.Equivalent = []string{"setting"}
	policyPath = writeGateFixture(t, directory, "unsupported", policy)
	if _, err := executeCommand(t.Context(), "gate", contractPath, policyPath, "--at", now); err == nil || !strings.Contains(err.Error(), "fleet requirements") {
		t.Fatalf("behavior-only gate accepted a configuration policy: %v", err)
	}
}
