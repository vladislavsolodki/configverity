package execution

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// A syntactically valid reference cannot grant access to an undeclared destination or reserved variable.
func TestRunnerDeclarationRejectsInvalidTrustMappings(t *testing.T) {
	for _, trial := range []struct {
		name string
		edit func(*Runner)
	}{
		{"relative executable", func(r *Runner) { r.Executable = "relative" }},
		{"reserved environment", func(r *Runner) { r.Environment = []string{"CONFIGVERITY_ARTIFACT"} }},
		{"invalid environment reference", func(r *Runner) { r.Variables = map[string]string{"fixture": "bad key"} }},
		{"unassigned variable target", func(r *Runner) { r.VariableTargets = map[string][]string{"TARGET": {"unassigned"}} }},
		{"duplicate variable reference", func(r *Runner) { r.VariableTargets = map[string][]string{"TARGET": {"one", "one"}} }},
		{"unassigned overlay target", func(r *Runner) { r.FileTargets = map[string][]string{"overlay": {"unassigned"}} }},
		{"invalid artifact path", func(r *Runner) { r.Artifacts = map[string]string{"app": "relative"} }},
		{"nul argument", func(r *Runner) { r.Arguments = []string{"bad\x00argument"} }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			runner := Runner{Header: protocol.Document("trustedRunner"), Context: "lab", Executable: os.Args[0],
				Variables: map[string]string{"one": "CV_ONE"}}
			trial.edit(&runner)
			path := filepath.Join(t.TempDir(), "runner.json")
			if err := protocol.Write(path, runner); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("loaded invalid local runner trust configuration")
			}
		})
	}
}

// Invalid artifact identity and unresolved authorized inputs must fail before
// application execution can create any results.
func TestRunnerChecksArtifactDigestAndDoesNotRunWithMissingInputs(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "app")
	content := []byte("fixture artifact")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	runner := Runner{TempRoot: directory, Artifacts: map[string]string{"app": path}}
	artifact := protocol.Artifact{ID: "app", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(content))}
	if resolved, err := resolveArtifact(runner, artifact); resolved != path || err != nil {
		t.Fatalf("digest did not verify: %v", err)
	}
	invalid := artifact
	invalid.Digest = "sha256:" + strings.Repeat("0", 64)
	if _, err := Run(context.Background(), runner, Experiment{Artifact: invalid}); err == nil {
		t.Fatal("ran with a mismatched artifact digest")
	}
	if _, err := Run(context.Background(), runner, Experiment{}); err == nil {
		t.Fatal("ran without an artifact")
	}
	for _, input := range []protocol.InputSet{
		{Unset: []string{"UNAUTHORIZED"}},
		{Files: map[string]string{"overlay": "unassigned"}},
	} {
		if _, err := Run(context.Background(), runner, Experiment{Artifact: artifact, Input: input}); err == nil {
			t.Fatal("ran with unauthorized input")
		}
	}
	runner.TempRoot = filepath.Join(directory, "missing")
	if _, err := Run(context.Background(), runner, Experiment{Artifact: artifact}); err == nil {
		t.Fatal("ran without a private attempt directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "app" {
		t.Fatalf("private files survived validation: %v %v", entries, err)
	}
}

// Evidence must match the attempt and release and supply the source named by each assertion.
func TestCollectSelectsEvidenceByAttemptReleaseAndAssertionSource(t *testing.T) {
	const attempt = "attempt-fixture"
	directory := t.TempDir()
	env := map[string]string{"CONFIGVERITY_RESULT": filepath.Join(directory, "result.json"),
		"CONFIGVERITY_JUNIT": filepath.Join(directory, "junit.xml"), "CONFIGVERITY_SNAPSHOT": filepath.Join(directory, "snapshot.json")}
	exit := 7
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.Combined,
		Assertions: []protocol.AssertionSpec{{ID: "boot", Source: "startup"}, {ID: "exit", Source: "exit", Exit: &exit},
			{ID: "test", Source: "junit", Tests: map[string]string{"*": "suite#chosen"}},
			{ID: "other", Source: "junit", Tests: map[string]string{"current": "suite#other", "*": "suite#chosen"}},
			{ID: "structured", Source: "structured"}}}
	plan, err := protocol.MakeCapture(document, "current")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	experiment := Experiment{Contract: document, Artifact: protocol.Artifact{ID: "app", Release: "current"},
		Cell: protocol.Cell{ID: "app.config", Capture: digest}}
	report := protocol.BehavioralResult{Header: protocol.Document("behavioralResult"), Experiment: experiment.Cell.ID,
		Attempt: attempt, Startup: "fail", Assertions: []protocol.Assertion{{ID: "undeclared", Outcome: "pass"}}}
	if err := protocol.Write(env["CONFIGVERITY_RESULT"], report); err != nil {
		t.Fatal(err)
	}
	xml := `<testsuite><testcase classname="suite" name="chosen"><failure>synthetic-private-log</failure></testcase><testcase classname="suite" name="other"><system-out>synthetic-private-log</system-out></testcase></testsuite>`
	if err := os.WriteFile(env["CONFIGVERITY_JUNIT"], []byte(xml), 0600); err != nil {
		t.Fatal(err)
	}
	captured := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Environment: "lab",
		Instance: "one", Release: "current", CapturePlan: digest, CapturedAt: "2026-12-02T00:00:00Z", Observations: []protocol.Observation{}}
	if err := protocol.Write(env["CONFIGVERITY_SNAPSHOT"], captured); err != nil {
		t.Fatal(err)
	}
	result := protocol.Result{Status: "completed", Attempt: attempt, RecordedAt: captured.CapturedAt}
	expected := []protocol.Assertion{{ID: "boot", Outcome: "fail"}, {ID: "exit", Outcome: "pass"},
		{ID: "test", Outcome: "fail"}, {ID: "other", Outcome: "pass"}, {ID: "structured", Outcome: "missing"}}
	if err := collect(experiment, env, exit, &result); err != nil || result.Status != "startupFailure" ||
		!reflect.DeepEqual(result.Assertions, expected) || !reflect.DeepEqual(result.Snapshot, &captured) {
		t.Fatalf("unexpected projected evidence: %#v %v", result, err)
	}
	experiment.Artifact.Release = "previous"
	if _, err := readSnapshot(experiment, env["CONFIGVERITY_SNAPSHOT"]); err == nil {
		t.Fatal("accepted a snapshot from another release")
	}
	experiment.Artifact.Release = "current"
	experiment.Contract.Environment = "another"
	if _, err := readSnapshot(experiment, env["CONFIGVERITY_SNAPSHOT"]); err == nil {
		t.Fatal("accepted a snapshot from another environment")
	}
	report.Startup = "unknown"
	if err := os.Remove(env["CONFIGVERITY_RESULT"]); err != nil {
		t.Fatal(err)
	}
	if err := protocol.Write(env["CONFIGVERITY_RESULT"], report); err != nil {
		t.Fatal(err)
	}
	if _, err := readStructured(env["CONFIGVERITY_RESULT"], experiment.Cell.ID, attempt); err == nil {
		t.Fatal("accepted an invalid startup outcome")
	}
}

// Malformed XML and ambiguous case identities cannot become behavioral results.
func TestJUnitRejectsMalformedStructureAndInvalidIdentities(t *testing.T) {
	for _, input := range []string{
		"\xff", "", "<testsuite>", "<invalid/>",
		`<testsuite><testcase name="one" name="two"/></testsuite>`,
		`<testsuite><testcase classname="suite"/></testsuite>`,
		`<testsuites><testcase name="outside-suite"/></testsuites>`,
		`<testsuite><system-out><testsuite><testcase name="logged"/></testsuite></system-out></testsuite>`,
		`<testsuite xmlns:extra="urn:metadata"><extra:testcase name="not-a-junit-case"/></testsuite>`,
		`<testsuite><testcase classname="not#a#class" name="ambiguous"/></testsuite>`,
		`<testsuite><testcase name="partial"/></testsuite>trailing text`,
		strings.Repeat("<testsuite>", protocol.DepthLimit+1) + strings.Repeat("</testsuite>", protocol.DepthLimit+1),
	} {
		if _, err := junit([]byte(input)); err == nil {
			t.Fatalf("accepted malformed JUnit document %.80q", input)
		}
	}
}

// An unexplained process failure cannot be promoted to an observed application assertion.
func TestNonzeroExitRequiresDeclaredEvidence(t *testing.T) {
	directory := t.TempDir()
	env := map[string]string{"CONFIGVERITY_RESULT": filepath.Join(directory, "behavior.json"),
		"CONFIGVERITY_JUNIT": filepath.Join(directory, "junit.xml"), "CONFIGVERITY_SNAPSHOT": filepath.Join(directory, "snapshot.json")}
	exit := 7
	for _, trial := range []struct {
		name string
		spec []protocol.AssertionSpec
		want string
	}{
		{"no explanation", nil, "infrastructureFailure"},
		{"missing structured assertion", []protocol.AssertionSpec{{ID: "target", Source: "structured"}}, "infrastructureFailure"},
		{"explicit expected exit", []protocol.AssertionSpec{{ID: "target", Source: "exit", Exit: &exit}}, "completed"},
		{"assertion failed", []protocol.AssertionSpec{{ID: "target", Source: "junit", Tests: map[string]string{"*": "suite#chosen"}}}, "completed"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			experiment := Experiment{Contract: protocol.Contract{Assertions: trial.spec}}
			xml := `<testsuite><testcase classname="suite" name="chosen"><failure/></testcase></testsuite>`
			if err := os.WriteFile(env["CONFIGVERITY_JUNIT"], []byte(xml), 0600); err != nil {
				t.Fatal(err)
			}
			result := protocol.Result{Status: "completed"}
			if err := collect(experiment, env, exit, &result); err != nil || result.Status != trial.want {
				t.Fatalf("unexpected process evidence: %#v %v", result, err)
			}
		})
	}
	env["CONFIGVERITY_JUNIT"] = directory
	if err := collect(Experiment{}, env, 0, &protocol.Result{Status: "completed"}); err == nil {
		t.Fatal("accepted a directory as test evidence")
	}
}
