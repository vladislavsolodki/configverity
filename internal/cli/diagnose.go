package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// DiagnosisReport records the matrix, release gate, isolation and replay as
// separate phases so reproducing a regression cannot clear the release violation.
type DiagnosisReport struct {
	protocol.Header
	Outcome      string                  `json:"outcome"`
	Mode         string                  `json:"mode,omitempty"`
	Work         string                  `json:"work,omitempty"`
	Matrix       *verify.MatrixReport    `json:"matrix,omitempty"`
	ReleaseGate  *protocol.Findings      `json:"releaseGate,omitempty"`
	Artifacts    []protocol.Artifact     `json:"artifacts"`
	Inputs       []string                `json:"inputs"`
	SelectedCell string                  `json:"selectedCell,omitempty"`
	Isolation    *isolation.Report       `json:"isolation,omitempty"`
	ChangeUnits  []protocol.Change       `json:"changeUnits,omitempty"`
	Bundle       string                  `json:"bundle,omitempty"`
	Replay       *isolation.ReplayReport `json:"replay,omitempty"`
	Observations []DiagnosisObservation  `json:"observations,omitempty"`
	Guidance     []protocol.Finding      `json:"guidance,omitempty"`
}

// DiagnosisObservation carries value-stripped provenance. Only experiment evidence
// has a matrix cell and attempt identity.
type DiagnosisObservation struct {
	Evidence    string               `json:"evidence"`
	Cell        string               `json:"cell,omitempty"`
	Attempt     string               `json:"attempt,omitempty"`
	Release     string               `json:"release"`
	Instance    string               `json:"instance"`
	Observation protocol.Observation `json:"observation"`
}

// diagnosisOptions holds the caller's separate grants for execution, gate evidence, isolation and replay.
type diagnosisOptions struct {
	runner, work                    string
	policy, baseline, candidate, at string
	cell, from, target, request     string
	instances                       []string
	resume, replay, isolate         bool
	maxAge                          time.Duration
}

// diagnoseCommand binds the allowed combinations of flags before opening workspace or evidence files.
func diagnoseCommand() *cobra.Command {
	command := &cobra.Command{Use: "diagnose [CONTRACT]", Short: "Execute and diagnose a declared release experiment", Args: cobra.MaximumNArgs(1)}
	flags := command.Flags()
	contractPath := flags.String("contract", "", "Application contract")
	var options diagnosisOptions
	flags.StringVar(&options.runner, "runner", "", "Trusted local runner definition")
	flags.StringVar(&options.work, "work", "", "Private directory for experiment evidence and the bundle")
	flags.StringVar(&options.policy, "policy", "", "Release-gate policy")
	flags.StringVar(&options.baseline, "baseline", "", "Approved baseline snapshot")
	flags.StringVar(&options.candidate, "candidate", "", "Candidate snapshot")
	flags.StringArrayVar(&options.instances, "instance", nil, "Additional candidate instance snapshot")
	flags.StringVar(&options.at, "at", "", "Explicit gate clock; defaults to the time of evaluation")
	flags.StringVar(&options.cell, "cell", "", "Failing matrix cell to investigate")
	flags.StringVar(&options.from, "from-input", "", "Baseline input for independent reference-change isolation")
	flags.StringVar(&options.target, "target", "", "Regression selector assertion:ID or rule:ID")
	flags.StringVar(&options.request, "request", "", "Explicit isolation request for atomic or constrained changes")
	flags.BoolVar(&options.resume, "resume", false, "Reuse compatible evidence in the work directory")
	flags.BoolVar(&options.isolate, "isolate", false, "Run the isolation selected in the contract")
	flags.BoolVar(&options.replay, "replay", false, "Run the verified bundle with the same trusted runner")
	flags.DurationVar(&options.maxAge, "reuse-max-age", 0, "Maximum age of a reused result or checkpoint")
	command.MarkFlagsRequiredTogether("baseline", "candidate")
	command.MarkFlagsMutuallyExclusive("from-input", "request", "isolate")
	output, format := outputFlag(command), formatFlag(command)
	command.RunE = func(command *cobra.Command, args []string) error {
		if err := options.validate(*format); err != nil {
			return err
		}
		path, err := diagnosisContractPath(*contractPath, args)
		if err != nil {
			return err
		}
		report, err := diagnose(command.Context(), path, options)
		if err != nil {
			return err
		}
		return emitDiagnosis(*output, *format, report)
	}
	return command
}

// diagnosisContractPath supports a positional contract or the named flag and rejects competing selections.
func diagnosisContractPath(flag string, args []string) (string, error) {
	if flag != "" && len(args) == 0 {
		return flag, nil
	}
	if flag == "" && len(args) == 1 {
		return args[0], nil
	}
	return "", errors.New("specify one contract using either --contract or the positional argument")
}

// validate rejects partial gate inputs and isolation selections before any executable is resolved.
func (options diagnosisOptions) validate(format string) error {
	if options.runner == "" || options.resume && (options.work == "" || options.maxAge <= 0) {
		return errors.New("runner is required; resume also requires work and a positive reuse-max-age")
	}
	if options.policy == "" && (options.at != "" || options.baseline != "" || options.candidate != "" || len(options.instances) != 0) {
		return errors.New("gate clock and snapshots require a release policy")
	}
	selected := options.request != "" || options.from != ""
	if selected != (options.cell != "") || options.replay && !selected && !options.isolate || options.target != "" && options.from == "" {
		return errors.New("isolation requires a cell and either a baseline input or a request; target selects a derived request")
	}
	if format != "json" && format != "terminal" && format != "markdown" {
		return errors.New("unsupported report format")
	}
	return nil
}

// diagnose validates the plan, runner, gate and optional target before opening
// the private workspace or launching any experiment.
func diagnose(ctx context.Context, path string, options diagnosisOptions) (report DiagnosisReport, failure error) {
	document, err := contract(path)
	if err != nil {
		return report, err
	}
	if err := options.selectDeclaredDiagnosis(document); err != nil {
		return report, err
	}
	plan, err := verify.Plan(document)
	if err != nil {
		return report, err
	}
	runner, err := execution.Load(options.runner)
	if err != nil {
		return report, err
	}
	gate, err := loadDiagnosisGate(document, options)
	if err != nil {
		return report, err
	}
	if gate != nil {
		if err := validateGateMatrixScope(document, gate.policy, plan); err != nil {
			return report, err
		}
	}
	target, err := prepareDiagnosisTarget(document, plan, options, gate)
	if err != nil {
		return report, err
	}
	generated := options.work == ""
	if generated {
		options.work, err = os.MkdirTemp(".", ".configverity-")
		if err != nil {
			return report, errors.New("could not create private diagnosis directory")
		}
	}
	unlock, err := openDiagnosisWork(options.work, options.resume || generated)
	if err != nil {
		return report, err
	}
	defer func() { failure = errors.Join(failure, unlock()) }()
	report, failure = runDiagnosis(ctx, document, plan, runner, options, gate, target)
	if generated {
		report.Work = filepath.Base(options.work)
	}
	return report, failure
}

// selectDeclaredDiagnosis uses the contract's target only after the caller opts in with the isolation flag.
func (options *diagnosisOptions) selectDeclaredDiagnosis(document protocol.Contract) error {
	if !options.isolate {
		return nil
	}
	if document.Diagnosis == nil || document.Diagnosis.Cell == "" || document.Diagnosis.FromInput == "" {
		return errors.New("--isolate requires a declared diagnosis cell and baseline input")
	}
	options.cell = document.Diagnosis.Cell
	options.from = document.Diagnosis.FromInput
	options.target = document.Diagnosis.Target
	return nil
}

// openDiagnosisWork serializes writers in a caller-controlled workspace. Its
// returned closure releases the lock and reports cleanup failures.
func openDiagnosisWork(path string, resume bool) (func() error, error) {
	if resume {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return nil, errors.New("resume requires a trusted regular diagnosis directory")
		}
	} else if err := os.Mkdir(path, 0700); err != nil {
		return nil, errors.New("diagnosis directory could not be created exclusively")
	}
	lock := filepath.Join(path, ".running")
	if err := os.Mkdir(lock, 0700); err != nil {
		return nil, errors.New("diagnosis directory is locked")
	}
	return func() error {
		if os.Remove(lock) != nil {
			return errors.New("diagnosis lock cleanup failed")
		}
		return nil
	}, nil
}

// runDiagnosis runs and verifies the matrix first so isolation investigates a confirmed cell outcome.
func runDiagnosis(ctx context.Context, document protocol.Contract, plan protocol.Plan, runner execution.Runner,
	options diagnosisOptions, gate *diagnosisGate, target *diagnosisTarget) (DiagnosisReport, error) {
	report := DiagnosisReport{Header: protocol.Document("diagnosisReport"), Outcome: verify.Incomplete,
		Mode: document.Mode, Artifacts: plan.Artifacts, Inputs: make([]string, 0, len(plan.Inputs)), SelectedCell: options.cell}
	for _, input := range plan.Inputs {
		report.Inputs = append(report.Inputs, input.ID)
	}
	directory := filepath.Join(options.work, "matrix")
	if err := executeMatrix(ctx, document, plan, runner, directory, reuseDirectory(directory, options.resume), options.maxAge); err != nil {
		report.addGuidance("matrix-evidence", "check-runner-and-attempts")
		return report, nil
	}
	results, err := diagnosisResults(directory, plan)
	if err != nil {
		return report, err
	}
	if err := report.evaluate(document, plan, results, gate); err != nil {
		return report, err
	}
	if target != nil {
		report.investigate(ctx, document, runner, *target, options)
	}
	return report, nil
}

// reuseDirectory opens an existing phase only during explicit resume; a new phase starts with a fresh directory.
func reuseDirectory(path string, resume bool) bool {
	_, err := os.Lstat(path)
	return resume && !errors.Is(err, os.ErrNotExist)
}

// diagnosisResults reads only the expected attempt slots derived from the validated plan.
func diagnosisResults(directory string, plan protocol.Plan) ([]protocol.Result, error) {
	var paths []string
	for _, cell := range plan.Cells {
		for i := 1; i <= plan.Budget.Attempts; i++ {
			paths = append(paths, filepath.Join(directory, fmt.Sprintf("%s.%03d.json", cell.ID, i)))
		}
	}
	return loadResults(paths)
}

// evaluate requires both matrix and gate passes for a release pass. A matrix
// with no gate can still confirm a violation or otherwise leave the decision incomplete.
func (report *DiagnosisReport) evaluate(document protocol.Contract, plan protocol.Plan, results []protocol.Result, gate *diagnosisGate) error {
	if gate == nil {
		matrix, err := verify.ReportMatrix(document, plan, results)
		if err != nil {
			return err
		}
		report.Matrix = &matrix
		reason := "supply-approved-baseline-candidate-and-policy"
		if document.Mode == protocol.BehaviorOnly {
			reason = "supply-approved-behavioral-release-policy"
		}
		report.addGuidance("release-evidence", reason)
	} else if err := report.evaluateGate(document, plan, results, gate); err != nil {
		return err
	}
	report.recordObservations(results)
	switch {
	case report.Matrix.Outcome == verify.Violation || report.ReleaseGate != nil && report.ReleaseGate.Outcome == verify.Violation:
		report.Outcome = verify.Violation
	case report.Matrix.Outcome == verify.Pass && report.ReleaseGate != nil && report.ReleaseGate.Outcome == verify.Pass:
		report.Outcome = verify.Pass
	}
	return nil
}

// recordObservations attributes each available experiment snapshot to its specific matrix attempt.
func (report *DiagnosisReport) recordObservations(results []protocol.Result) {
	for _, result := range results {
		if result.Snapshot == nil {
			continue
		}
		report.appendObservationMetadata(result.Cell, result.Attempt, *result.Snapshot)
	}
}

// appendObservationMetadata strips values and bounds the projection while retaining source and attempt identity.
func (report *DiagnosisReport) appendObservationMetadata(cell, attempt string, snapshot protocol.Snapshot) {
	evidence := "experiment"
	if attempt == "" {
		evidence, cell = cell, ""
	}
	limit := min(len(snapshot.Observations), protocol.CollectionMax-len(report.Observations))
	if limit < len(snapshot.Observations) && !slices.ContainsFunc(report.Guidance, func(item protocol.Finding) bool {
		return item.ID == "observation-metadata"
	}) {
		report.addGuidance("observation-metadata", "see-per-attempt-snapshots-for-the-complete-evidence")
	}
	for _, item := range snapshot.Observations[:limit] {
		item.Value = nil
		report.Observations = append(report.Observations, DiagnosisObservation{Evidence: evidence, Cell: cell,
			Attempt: attempt, Release: snapshot.Release, Instance: snapshot.Instance, Observation: item})
	}
}

// addGuidance records why a phase could not supply evidence without disclosing raw input errors.
func (report *DiagnosisReport) addGuidance(id, reason string) {
	report.Guidance = append(report.Guidance, verify.Check(id, verify.Incomplete, reason))
}

// emitDiagnosis emits the complete JSON report or a deterministic human-readable projection before returning its status.
func emitDiagnosis(output, format string, report DiagnosisReport) error {
	if format == "json" {
		if err := protocol.Write(output, report); err != nil {
			return err
		}
		return exitFor(report.Outcome)
	}
	checks := slices.Clone(report.Guidance)
	if report.Work != "" {
		checks = append(checks, verify.Check("work", "available", report.Work))
	}
	if report.ReleaseGate != nil {
		checks = append(checks, verify.Check("release-gate", report.ReleaseGate.Outcome, "release-decision"))
		checks = append(checks, report.ReleaseGate.Checks...)
	}
	if report.Matrix != nil {
		checks = append(checks, diagnosisMatrixChecks(*report.Matrix)...)
	}
	for _, item := range report.Observations {
		scope := item.Cell
		if scope == "" {
			scope = item.Evidence
		}
		checks = append(checks, verify.Check(scope+"."+item.Observation.ID, item.Observation.State, item.Observation.Source))
	}
	if report.Isolation != nil {
		checks = append(checks, verify.Check("isolation", report.Isolation.Outcome, report.Isolation.Target))
		for _, id := range report.Isolation.Retained {
			checks = append(checks, verify.Check(id, "retained", "change-unit"))
		}
	}
	if report.Bundle != "" {
		checks = append(checks, verify.Check("bundle", "available", "validated-reproduction-bundle"))
	}
	if report.Replay != nil {
		checks = append(checks, verify.Check("replay", report.Replay.Outcome, report.Replay.Target))
	}
	return emit(output, format, protocol.Findings{Header: report.Header, Outcome: report.Outcome, Mode: report.Mode, Checks: checks})
}

// diagnosisMatrixChecks orders cell and path findings and includes the reason for nonpassing checks.
func diagnosisMatrixChecks(matrix verify.MatrixReport) []protocol.Finding {
	var checks []protocol.Finding
	for _, id := range slices.Sorted(maps.Keys(matrix.Cells)) {
		cell := matrix.Cells[id]
		checks = append(checks, verify.Check(id, cell.Outcome, "cell"))
		for _, check := range cell.Checks {
			if check.Outcome != verify.Pass {
				checks = append(checks, verify.Check(id+"."+check.ID, check.Outcome, check.Reason))
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(matrix.Paths)) {
		checks = append(checks, verify.Check(id, matrix.Paths[id], "path"))
	}
	return checks
}
