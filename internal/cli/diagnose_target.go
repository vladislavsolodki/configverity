package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// diagnosisTarget couples a matrix cell with a request checked against its artifact and changed input.
type diagnosisTarget struct {
	cell    protocol.Cell
	request isolation.Request
}

// prepareDiagnosisTarget validates the chosen cell and restricts a gated diagnosis to the candidate release.
func prepareDiagnosisTarget(document protocol.Contract, plan protocol.Plan, options diagnosisOptions, gate *diagnosisGate) (*diagnosisTarget, error) {
	if options.cell == "" {
		return nil, nil
	}
	index := slices.IndexFunc(plan.Cells, func(cell protocol.Cell) bool { return cell.ID == options.cell })
	if index < 0 {
		return nil, errors.New("selected isolation cell is outside the experiment plan")
	}
	cell := plan.Cells[index]
	artifact := plan.Artifacts[slices.IndexFunc(plan.Artifacts, func(a protocol.Artifact) bool { return a.ID == cell.Artifact })]
	input := plan.Inputs[slices.IndexFunc(plan.Inputs, func(a protocol.InputSet) bool { return a.ID == cell.Input })]
	if gate != nil && artifact.Release != gate.policy.Candidate {
		return nil, errors.New("selected isolation cell must use the gate candidate release")
	}
	request, err := diagnosisRequest(plan, options, artifact, input)
	if err != nil {
		return nil, err
	}
	if err := validateDiagnosisRequest(document, request, artifact, input); err != nil {
		return nil, err
	}
	return &diagnosisTarget{cell: cell, request: request}, nil
}

// diagnosisRequest loads explicit grouping or derives independent reference changes within the plan's limits.
func diagnosisRequest(plan protocol.Plan, options diagnosisOptions, artifact protocol.Artifact, input protocol.InputSet) (isolation.Request, error) {
	if options.request != "" {
		return isolationRequest(options.request)
	}
	index := slices.IndexFunc(plan.Inputs, func(candidate protocol.InputSet) bool { return candidate.ID == options.from })
	if index < 0 || options.from == input.ID || plan.Budget.MaxExperiments < 2 {
		return isolation.Request{}, errors.New("derived isolation needs a distinct declared baseline input and a budget of at least two probes")
	}
	base := plan.Inputs[index]
	changes, err := deriveChanges(base, input)
	if err != nil {
		return isolation.Request{}, err
	}
	budget := plan.Budget
	budget.MaxExperiments = min(1000, budget.MaxExperiments)
	request := isolation.Request{Header: protocol.Document("isolationRequest"), Artifact: artifact, Baseline: base,
		Changes: changes, Budget: budget}
	if options.target != "" {
		category, id, valid := strings.Cut(options.target, ":")
		if !valid || !protocol.ID(id) || category != "assertion" && category != "rule" {
			return isolation.Request{}, errors.New("target must be assertion:ID or rule:ID")
		}
		request.Category, request.Target = category, id
	}
	return request, nil
}

// validateDiagnosisRequest checks that applying every change materializes the
// selected cell's input, including its set of removed environment variables.
func validateDiagnosisRequest(document protocol.Contract, request isolation.Request, artifact protocol.Artifact, input protocol.InputSet) error {
	if request.Artifact != artifact || len(request.Changes) == 0 {
		return errors.New("isolation request must describe a changed configuration for the selected artifact")
	}
	if request.Target != "" {
		if err := isolation.Validate(document, request); err != nil {
			return err
		}
	}
	groups := make([]string, len(request.Changes))
	for i, group := range request.Changes {
		groups[i] = group.ID
	}
	materialized, err := isolation.Materialize(request, groups)
	if err != nil || !maps.Equal(materialized.Files, input.Files) || !maps.Equal(materialized.Variables, input.Variables) ||
		!slices.Equal(slices.Sorted(slices.Values(materialized.Unset)), slices.Sorted(slices.Values(input.Unset))) {
		return errors.New("isolation changes do not materialize the selected cell input; use an explicit compatible request")
	}
	return nil
}

// deriveChanges treats changed references as independent edits. Supply an
// explicit request for grouped actions, dependencies or unsupported derivations.
func deriveChanges(before, after protocol.InputSet) ([]protocol.Change, error) {
	var changes []protocol.Change
	appendChange := func(kind, target, operation, reference string) {
		id := kind + "." + target
		if !protocol.ID(id) {
			id = fmt.Sprintf("change-%d", len(changes)+1)
		}
		changes = append(changes, protocol.Change{ID: id,
			Actions: []protocol.Action{{Operation: operation, Target: target, Reference: reference}}})
	}
	for _, key := range changedReferences(before.Variables, after.Variables) {
		old, current := before.Variables[key], after.Variables[key]
		switch {
		case old == "":
			appendChange("env", key, "envAdd", current)
		case current == "":
			appendChange("env", key, "envRemove", "")
		default:
			appendChange("env", key, "envChange", current)
		}
	}
	for _, key := range changedReferences(before.Files, after.Files) {
		current := after.Files[key]
		switch {
		case current == "":
			return nil, errors.New("file input removal cannot be derived as a change")
		case before.Files[key] == "":
			appendChange("file", key, "fileAdd", current)
		default:
			appendChange("file", key, "fileReplace", current)
		}
	}
	return changes, nil
}

// changedReferences enumerates changed keys deterministically without resolving their private values.
func changedReferences(before, after map[string]string) []string {
	keys := make(map[string]bool)
	for key, value := range before {
		if after[key] != value {
			keys[key] = true
		}
	}
	for key, value := range after {
		if before[key] != value {
			keys[key] = true
		}
	}
	return slices.Sorted(maps.Keys(keys))
}

// investigate confirms a specific failure before opening checkpoints or launching independent isolation probes.
func (report *DiagnosisReport) investigate(ctx context.Context, document protocol.Contract, runner execution.Runner,
	target diagnosisTarget, options diagnosisOptions) {
	request := target.request
	if !selectDiagnosisFailure(document, report.Matrix.Cells[target.cell.ID], &request) {
		report.diagnosticIncomplete("failure-selection", "select-one-confirmed-rule-or-required-assertion")
		return
	}
	report.Outcome = verify.Violation
	report.ChangeUnits = request.Changes
	directory := filepath.Join(options.work, "isolation")
	progress, err := isolation.OpenProgress(directory, document, request, runner.Context,
		reuseDirectory(directory, options.resume), options.maxAge)
	if err != nil {
		report.diagnosticIncomplete("isolation-evidence", "check-compatible-isolation-checkpoints")
		return
	}
	findings, runErr := isolation.Run(ctx, document, runner, request, progress)
	report.Isolation = &findings
	if errors.Join(runErr, progress.Close()) != nil || !confirmedReproducer(findings.Outcome) {
		report.diagnosticIncomplete("reproduction", "target-reproduction-was-not-confirmed")
		return
	}
	bundle := isolation.Bundle{Contract: document, Request: request, Report: findings}
	report.finishReproduction(ctx, runner, options, bundle)
}

// confirmedReproducer separates a proven failing input from inconclusive evidence, irrespective of minimization.
func confirmedReproducer(outcome string) bool {
	return outcome == "verified_1_minimal" || outcome == "confirmed_reduced" || outcome == "confirmed_original"
}

// selectDiagnosisFailure requires a confirmed matrix violation with complete
// evidence. It infers a target only if exactly one eligible assertion or rule failed.
func selectDiagnosisFailure(document protocol.Contract, cell protocol.Findings, request *isolation.Request) bool {
	if cell.Outcome != verify.Violation || slices.ContainsFunc(cell.Checks, func(check protocol.Finding) bool {
		return check.Outcome == verify.Incomplete
	}) {
		return false
	}
	violations := make(map[string]bool)
	for _, check := range cell.Checks {
		violations[check.ID] = check.Outcome == verify.Violation
	}
	var selected []protocol.Finding
	for _, assertion := range document.Assertions {
		if assertion.Required && violations["assertion."+assertion.ID] {
			selected = append(selected, verify.Check(assertion.ID, "assertion", ""))
		}
	}
	for _, rule := range document.Rules {
		if violations[rule.ID] {
			selected = append(selected, verify.Check(rule.ID, "rule", ""))
		}
	}
	if request.Target == "" && len(selected) == 1 {
		request.Target, request.Category = selected[0].ID, selected[0].Outcome
	}
	return slices.ContainsFunc(selected, func(item protocol.Finding) bool {
		return item.ID == request.Target && item.Outcome == request.Category
	}) && isolation.Validate(document, *request) == nil
}

// finishReproduction validates the bundle before running any separately requested replay.
func (report *DiagnosisReport) finishReproduction(ctx context.Context, runner execution.Runner, options diagnosisOptions, bundle isolation.Bundle) {
	const name = "bundle"
	path := filepath.Join(options.work, name)
	verified, err := diagnosisBundle(path, bundle, options.resume)
	if err != nil {
		report.diagnosticIncomplete("bundle", "check-reproduction-directory-and-evidence")
		return
	}
	report.Bundle = name
	if options.replay {
		replay, err := isolation.Replay(ctx, verified, runner, nil)
		if err != nil {
			report.diagnosticIncomplete("replay", "check-replay-runner-and-inputs")
			return
		}
		report.Replay = &replay
		if replay.Outcome != "reproduced" {
			report.diagnosticIncomplete("replay", "target-not-confirmed-during-replay")
		}
	}
}

// diagnosisBundle validates even a resumed bundle against the current confirmed
// contract, request and report before passing it to replay.
func diagnosisBundle(path string, expected isolation.Bundle, resume bool) (isolation.Bundle, error) {
	_, err := os.Lstat(path)
	if !resume || errors.Is(err, os.ErrNotExist) {
		if err := isolation.CreateBundle(path, expected); err != nil {
			return isolation.Bundle{}, err
		}
	}
	stored, err := isolation.ReadBundle(path)
	if err != nil {
		return isolation.Bundle{}, err
	}
	for _, part := range [][2]any{{stored.Contract, expected.Contract}, {stored.Request, expected.Request}, {stored.Report, expected.Report}} {
		got, first := protocol.Digest(part[0])
		want, second := protocol.Digest(part[1])
		if first != nil || second != nil || got != want {
			return isolation.Bundle{}, errors.New("stored bundle differs from the confirmed diagnosis")
		}
	}
	return stored, nil
}

// diagnosticIncomplete reports unavailable reproduction evidence while preserving an established release violation.
func (report *DiagnosisReport) diagnosticIncomplete(id, reason string) {
	report.addGuidance(id, reason)
	if report.Outcome != verify.Violation {
		report.Outcome = verify.Incomplete
	}
}
