// Package execution runs explicitly trusted adapters and admits only the evidence
// attributable to each attempt. Process and filesystem boundaries are not a sandbox.
package execution

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Runner is the separately trusted local execution policy. It maps logical references
// to allowed executable, artifact, environment, and file inputs.
type Runner struct {
	protocol.Header
	Context         string              `json:"context"`
	Executable      string              `json:"executable"`
	Arguments       []string            `json:"arguments"`
	Directory       string              `json:"directory,omitempty"`
	TempRoot        string              `json:"tempRoot,omitempty"`
	Environment     []string            `json:"environment,omitempty"`
	Artifacts       map[string]string   `json:"artifacts"`
	Variables       map[string]string   `json:"variables,omitempty"`
	Files           map[string]string   `json:"files,omitempty"`
	VariableTargets map[string][]string `json:"variableTargets,omitempty"`
	FileTargets     map[string][]string `json:"fileTargets,omitempty"`
}

// runProcess defaults to failure on platforms without the trusted execution adapter.
var runProcess = func(context.Context, string, []string, []string, string) (int, string) {
	return -1, "infrastructureFailure"
}

// Load decodes and validates the runner policy selected by the operator.
func Load(path string) (Runner, error) {
	runner, err := protocol.Load[Runner](path, "trustedRunner")
	if err != nil {
		return Runner{}, err
	}
	if !protocol.ID(runner.Context) || !filepath.IsAbs(runner.Executable) ||
		(runner.Directory != "" && !filepath.IsAbs(runner.Directory)) ||
		(runner.TempRoot != "" && !filepath.IsAbs(runner.TempRoot)) {
		return Runner{}, errors.New("invalid trusted runner identity or path")
	}
	if err := runner.validateEnvironment(); err != nil {
		return Runner{}, err
	}
	if err := runner.validateFiles(); err != nil {
		return Runner{}, err
	}
	for _, argument := range runner.Arguments {
		if strings.ContainsRune(argument, 0) {
			return Runner{}, errors.New("invalid trusted argument")
		}
	}
	return runner, nil
}

// validateEnvironment checks host reference names and separately validates the destinations a contract can populate.
func (runner Runner) validateEnvironment() error {
	for _, name := range runner.Environment {
		if !allowedEnvTarget(name) {
			return errors.New("invalid forwarded environment key")
		}
	}
	for reference, variable := range runner.Variables {
		if !protocol.ID(reference) || !protocol.EnvKey(variable) {
			return errors.New("invalid trusted environment reference")
		}
	}
	for target, references := range runner.VariableTargets {
		if !allowedEnvTarget(target) || !referencesExist(references, runner.Variables) {
			return errors.New("invalid authorized environment target")
		}
	}
	return nil
}

// allowedEnvTarget reserves the runner protocol's environment namespace for the adapter.
func allowedEnvTarget(name string) bool {
	return protocol.EnvKey(name) && !strings.HasPrefix(name, "CONFIGVERITY_")
}

// validateFiles checks authorization references and requires artifact and file paths to be absolute.
func (runner Runner) validateFiles() error {
	for target, references := range runner.FileTargets {
		if !protocol.ID(target) || !referencesExist(references, runner.Files) {
			return errors.New("invalid authorized file target")
		}
	}
	for _, files := range []map[string]string{runner.Artifacts, runner.Files} {
		if !validReferencePaths(files) {
			return errors.New("invalid trusted file reference")
		}
	}
	return nil
}

// validReferencePaths validates logical names and local paths before any attempt resolves an artifact or input.
func validReferencePaths(files map[string]string) bool {
	for reference, file := range files {
		if !protocol.ID(reference) || !filepath.IsAbs(file) {
			return false
		}
	}
	return true
}

// referencesExist requires a destination's allowed references to be unique and defined by the runner.
func referencesExist(references []string, mapping map[string]string) bool {
	seen := map[string]bool{}
	for _, reference := range references {
		if seen[reference] || mapping[reference] == "" {
			return false
		}
		seen[reference] = true
	}
	return true
}

// Experiment is the contract-bound artifact and input selection for one execution attempt.
type Experiment struct {
	Contract protocol.Contract
	Plan     string
	Cell     protocol.Cell
	Artifact protocol.Artifact
	Input    protocol.InputSet
}

// Run creates a private attempt directory, resolves its approved inputs, and runs the
// trusted adapter under ctx. A failed cleanup discards evidence and makes the result
// an infrastructure failure. Raw command output and input values are not in the result.
func Run(ctx context.Context, runner Runner, experiment Experiment) (result protocol.Result, failure error) {
	id := "attempt-" + hex.EncodeToString(random())
	result = protocol.Result{Header: protocol.Document("experimentResult"), Plan: experiment.Plan, Cell: experiment.Cell.ID,
		Artifact: experiment.Artifact.ID, Input: experiment.Input.ID, Attempt: id, Context: runner.Context,
		RecordedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	directory, err := os.MkdirTemp(runner.TempRoot, "configverity-attempt-*")
	if err != nil {
		return result, errors.New("could not create private attempt directory")
	}
	defer func() {
		if os.RemoveAll(directory) != nil {
			result.Status, result.Assertions, result.Snapshot, result.SnapshotAssociation = "infrastructureFailure", nil, nil, ""
		}
	}()
	artifact, err := resolveArtifact(runner, experiment.Artifact)
	if err != nil {
		return result, err
	}
	environment, err := materialize(runner, experiment.Input, directory)
	if err != nil {
		return result, err
	}
	environment["CONFIGVERITY_ARTIFACT"] = artifact
	environment["CONFIGVERITY_EXPERIMENT"] = experiment.Cell.ID
	environment["CONFIGVERITY_ATTEMPT"] = id
	environment["CONFIGVERITY_RESULT"] = filepath.Join(directory, "behavior.json")
	environment["CONFIGVERITY_SNAPSHOT"] = filepath.Join(directory, "snapshot.json")
	environment["CONFIGVERITY_JUNIT"] = filepath.Join(directory, "junit.xml")
	values := make([]string, 0, len(environment))
	for _, key := range slices.Sorted(maps.Keys(environment)) {
		values = append(values, key+"="+environment[key])
	}
	working := runner.Directory
	if working == "" {
		working = directory
	}
	exit, status := runProcess(ctx, runner.Executable, runner.Arguments, values, working)
	result.Status = status
	if status != "completed" {
		return result, nil
	}
	if err := collect(experiment, environment, exit, &result); err != nil {
		result.Status, result.Snapshot, result.Assertions, result.SnapshotAssociation = "invalidEvidence", nil, nil, ""
	}
	return result, nil
}

// random supplies entropy for an attempt identity independent of its input selection.
func random() []byte {
	value := make([]byte, 12)
	rand.Read(value)
	return value
}

// resolveArtifact checks the authorized artifact mapping and verifies the digest when the plan pins one.
func resolveArtifact(runner Runner, artifact protocol.Artifact) (result string, failure error) {
	path := runner.Artifacts[artifact.ID]
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("trusted artifact reference is unavailable")
	}
	if artifact.Digest == "" {
		return path, nil
	}
	if info.Size() > 512<<20 {
		return "", errors.New("artifact exceeds integrity check limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("artifact could not be opened")
	}
	defer func() {
		if err := file.Close(); err != nil && failure == nil {
			result, failure = "", errors.New("artifact could not be closed")
		}
	}()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return "", errors.New("artifact identity changed")
	}
	digest := sha256.New()
	if n, err := io.Copy(digest, io.LimitReader(file, 512<<20+1)); err != nil || n != info.Size() ||
		"sha256:"+hex.EncodeToString(digest.Sum(nil)) != artifact.Digest {
		return "", errors.New("artifact integrity mismatch")
	}
	return path, nil
}

// materialize resolves approved inputs into the private attempt workspace before starting the process.
func materialize(runner Runner, input protocol.InputSet, directory string) (map[string]string, error) {
	env, err := materializeEnvironment(runner, input)
	if err != nil {
		return nil, err
	}
	files, err := materializeFiles(runner, input, directory)
	if err != nil {
		return nil, err
	}
	env["CONFIGVERITY_FILES"] = files
	return env, nil
}

// materializeEnvironment projects only permitted host variables and selected references into the child.
func materializeEnvironment(runner Runner, input protocol.InputSet) (map[string]string, error) {
	env := map[string]string{}
	for _, key := range runner.Environment {
		if value, ok := os.LookupEnv(key); ok {
			env[key] = value
		}
	}
	for key, reference := range input.Variables {
		name, found := runner.Variables[reference]
		value, set := os.LookupEnv(name)
		if !found || !set || !slices.Contains(runner.VariableTargets[key], reference) {
			return nil, errors.New("environment input reference or target is unauthorized or unresolved")
		}
		env[key] = value
	}
	for _, key := range input.Unset {
		if _, permitted := runner.VariableTargets[key]; !permitted {
			return nil, errors.New("environment removal target is unauthorized")
		}
		delete(env, key)
	}
	return env, nil
}

// materializeFiles copies approved input references into this attempt's workspace.
func materializeFiles(runner Runner, input protocol.InputSet, directory string) (string, error) {
	files := filepath.Join(directory, "inputs")
	if err := os.Mkdir(files, 0700); err != nil {
		return "", errors.New("could not create private input directory")
	}
	for name, reference := range input.Files {
		if !protocol.ID(name) || !slices.Contains(runner.FileTargets[name], reference) {
			return "", errors.New("file input reference or target is unauthorized")
		}
		data, err := protocol.ReadFile(runner.Files[reference])
		if err != nil || os.WriteFile(filepath.Join(files, name), data, 0600) != nil {
			return "", errors.New("trusted file reference could not be materialized")
		}
	}
	return files, nil
}

// collect projects declared assertion outcomes, then associates a compatible snapshot
// with this attempt when the mode uses configuration evidence.
func collect(experiment Experiment, env map[string]string, exit int, result *protocol.Result) error {
	report, err := readStructured(env["CONFIGVERITY_RESULT"], experiment.Cell.ID, result.Attempt)
	if err != nil {
		return err
	}
	if report.Startup == "fail" {
		result.Status = "startupFailure"
	}
	tests, err := readJUnit(env["CONFIGVERITY_JUNIT"])
	if err != nil {
		return err
	}
	result.Assertions = append(result.Assertions, assertionOutcomes(experiment, report, tests, exit)...)
	if exit != 0 && result.Status == "completed" && !exitExplained(experiment.Contract.Assertions, result.Assertions) {
		result.Status = "infrastructureFailure"
	}
	if experiment.Contract.Mode == protocol.BehaviorOnly {
		return nil
	}
	result.Snapshot, err = readSnapshot(experiment, env["CONFIGVERITY_SNAPSHOT"])
	if err != nil || result.Snapshot == nil {
		return err
	}
	result.SnapshotAssociation, err = protocol.AssociateSnapshot(*result)
	return err
}

// readStructured validates the child result and its echoed experiment and attempt IDs before using assertions.
func readStructured(path, experiment, attempt string) (protocol.BehavioralResult, error) {
	if !fileExists(path) {
		return protocol.BehavioralResult{}, nil
	}
	report, err := protocol.Load[protocol.BehavioralResult](path, "behavioralResult")
	if err != nil || report.Experiment != experiment || report.Attempt != attempt ||
		protocol.ValidateAssertions(report.Assertions) != nil {
		return protocol.BehavioralResult{}, errors.New("invalid structured test evidence")
	}
	if report.Startup != "" && report.Startup != "pass" && report.Startup != "fail" {
		return protocol.BehavioralResult{}, errors.New("invalid startup evidence")
	}
	return report, nil
}

// readJUnit reads the attempt's bounded JUnit report and projects only identities and statuses.
func readJUnit(path string) (map[string]string, error) {
	if !fileExists(path) {
		return nil, nil
	}
	data, err := protocol.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return junit(data)
}

// assertionOutcomes emits the evidence selected by the contract, leaving unreported assertions unavailable.
func assertionOutcomes(experiment Experiment, report protocol.BehavioralResult, tests map[string]string, exit int) []protocol.Assertion {
	structured := map[string]string{}
	for _, assertion := range report.Assertions {
		structured[assertion.ID] = assertion.Outcome
	}
	var results []protocol.Assertion
	for _, spec := range experiment.Contract.Assertions {
		outcome := assertionOutcome(spec, structured, tests, experiment.Artifact.Release, report.Startup, exit)
		if outcome == "" {
			outcome = "missing"
		}
		results = append(results, protocol.Assertion{ID: spec.ID, Outcome: outcome})
	}
	return results
}

// assertionOutcome uses just the declared source. A JUnit selector for the release takes priority over the shared one.
func assertionOutcome(spec protocol.AssertionSpec, structured, tests map[string]string, release, startup string, exit int) string {
	switch spec.Source {
	case "structured":
		return structured[spec.ID]
	case "startup":
		return startup
	case "exit":
		if spec.Exit != nil && *spec.Exit == exit {
			return "pass"
		}
		return "fail"
	case "junit":
		test, exists := spec.Tests[release]
		if !exists {
			test = spec.Tests["*"]
		}
		return tests[test]
	default:
		return ""
	}
}

// exitExplained accepts a nonzero process code only with a reported failure or an explicitly expected exit status.
func exitExplained(specs []protocol.AssertionSpec, assertions []protocol.Assertion) bool {
	for _, assertion := range assertions {
		if assertion.Outcome == "fail" {
			return true
		}
		if assertion.Outcome == "pass" && slices.ContainsFunc(specs, func(spec protocol.AssertionSpec) bool {
			return spec.ID == assertion.ID && spec.Source == "exit"
		}) {
			return true
		}
	}
	return false
}

// readSnapshot accepts absent evidence as nil and rejects evidence with an incompatible release or capture plan.
func readSnapshot(experiment Experiment, path string) (*protocol.Snapshot, error) {
	if !fileExists(path) {
		return nil, nil
	}
	snapshot, err := protocol.Load[protocol.Snapshot](path, "snapshot")
	if err != nil || snapshot.Release != experiment.Artifact.Release || snapshot.CapturePlan != experiment.Cell.Capture {
		return nil, errors.New("snapshot does not match the execution")
	}
	if _, err := verify.Snapshot(experiment.Contract, snapshot); err != nil {
		return nil, err
	}
	return &snapshot, nil
}

// fileExists distinguishes absent evidence from a path that must be validated by its reader.
func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}
