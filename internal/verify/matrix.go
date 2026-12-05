package verify

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// MatrixReport preserves cell, deployment path, sensitivity, and attribution outcomes.
type MatrixReport struct {
	protocol.Header
	Outcome     string                       `json:"outcome"`
	Mode        string                       `json:"mode,omitempty"`
	Cells       map[string]protocol.Findings `json:"cells"`
	Paths       map[string]string            `json:"paths"`
	Sensitivity []protocol.Finding           `json:"sensitivity"`
	Attribution map[string]map[string]string `json:"attribution,omitempty"`
}

// Plan derives a deterministic experiment matrix and binds it to the contract's verification policy.
func Plan(contract protocol.Contract) (protocol.Plan, error) {
	spec := contract.Matrix
	if spec == nil || len(spec.Artifacts) == 0 || len(spec.Inputs) == 0 {
		return protocol.Plan{}, errors.New("matrix requires artifacts and inputs")
	}
	if len(contract.Observations)+len(contract.Rules)+len(contract.Assertions) == 0 {
		return protocol.Plan{}, errors.New("matrix requires declared configuration or behavioral evidence")
	}
	if spec.Budget.MaxExperiments < 1 || spec.Budget.MaxExperiments > 10000 ||
		spec.Budget.Attempts < 1 || spec.Budget.Attempts > 10 || spec.Budget.TimeoutMillis < 1 ||
		spec.Budget.TotalMillis < spec.Budget.TimeoutMillis || spec.Budget.TotalMillis > 86400000 {
		return protocol.Plan{}, errors.New("invalid execution budget")
	}
	artifacts, inputs := slices.Clone(spec.Artifacts), slices.Clone(spec.Inputs)
	for index := range artifacts {
		if artifacts[index].Release == "" {
			artifacts[index].Release = artifacts[index].ID
		}
	}
	slices.SortFunc(artifacts, func(a, b protocol.Artifact) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(inputs, func(a, b protocol.InputSet) int { return strings.Compare(a.ID, b.ID) })
	optional, err := indexOptionalCells(spec.Optional)
	if err != nil {
		return protocol.Plan{}, err
	}
	if err := validateArtifacts(artifacts); err != nil {
		return protocol.Plan{}, err
	}
	if err := validateInputs(inputs); err != nil {
		return protocol.Plan{}, err
	}
	if len(artifacts)*len(inputs) > spec.Budget.MaxExperiments {
		return protocol.Plan{}, errors.New("matrix exceeds the declared experiment budget")
	}
	policy, err := protocol.Digest(struct {
		Mode       string                   `json:"mode,omitempty"`
		Rules      []protocol.Rule          `json:"rules"`
		Assertions []protocol.AssertionSpec `json:"assertions"`
	}{contract.Mode, contract.Rules, contract.Assertions})
	if err != nil {
		return protocol.Plan{}, err
	}
	plan := protocol.Plan{Header: protocol.Document("experimentPlan"), Application: contract.Application,
		Environment: contract.Environment, Policy: policy, Artifacts: artifacts, Inputs: inputs, Budget: spec.Budget,
		Paths: spec.Paths, Sensitivities: spec.Sensitivities, Attribution: spec.Attribution}
	cells, err := makeMatrixCells(contract, &plan, optional)
	if err != nil {
		return protocol.Plan{}, err
	}
	if err := validateMatrixPaths(plan.Paths, cells); err != nil {
		return protocol.Plan{}, err
	}
	if err := validateRelations(contract, plan, cells); err != nil {
		return protocol.Plan{}, err
	}
	return plan, nil
}

// indexOptionalCells associates declared optional cells by their derived identity.
func indexOptionalCells(declared []string) (map[string]bool, error) {
	optional := map[string]bool{}
	for _, cell := range declared {
		if optional[cell] {
			return nil, errors.New("duplicate optional experiment")
		}
		optional[cell] = true
	}
	return optional, nil
}

// validateArtifacts checks logical artifact, release and optional content identities before constructing cells.
func validateArtifacts(artifacts []protocol.Artifact) error {
	for i, artifact := range artifacts {
		if !protocol.ID(artifact.ID) || !protocol.ID(artifact.Release) ||
			strings.Contains(artifact.ID, ".") || (i > 0 && artifacts[i-1].ID == artifact.ID) ||
			(artifact.Digest != "" && !protocol.IsDigest(artifact.Digest)) {
			return errors.New("invalid or duplicate artifact")
		}
	}
	return nil
}

// validateInputs checks declarations of environment and file references without resolving their values.
func validateInputs(inputs []protocol.InputSet) error {
	for i, input := range inputs {
		if err := ValidateInput(input); err != nil {
			return err
		}
		if i > 0 && inputs[i-1].ID == input.ID {
			return errors.New("duplicate input identity")
		}
	}
	return nil
}

// makeMatrixCells constructs deterministic artifact and input pairs with their applicable capture identities.
func makeMatrixCells(contract protocol.Contract, plan *protocol.Plan, optional map[string]bool) (map[string]protocol.Cell, error) {
	cells := map[string]protocol.Cell{}
	for _, artifact := range plan.Artifacts {
		capture, err := protocol.MakeCapture(contract, artifact.Release)
		if err != nil {
			return nil, err
		}
		digest, err := protocol.Digest(capture)
		if err != nil {
			return nil, err
		}
		for _, input := range plan.Inputs {
			id := artifact.ID + "." + input.ID
			cell := protocol.Cell{ID: id, Artifact: artifact.ID, Input: input.ID, Capture: digest, Required: !optional[id]}
			cells[id] = cell
			plan.Cells = append(plan.Cells, cell)
			delete(optional, id)
		}
	}
	if len(optional) != 0 {
		return nil, errors.New("optional experiment refers to an unknown cell")
	}
	return cells, nil
}

// validateMatrixPaths admits only paths through known cells so the gate can evaluate every declared step.
func validateMatrixPaths(declared []protocol.Path, cells map[string]protocol.Cell) error {
	paths := map[string]bool{}
	for _, path := range declared {
		if !protocol.ID(path.ID) || paths[path.ID] || len(path.Cells) == 0 {
			return errors.New("invalid or duplicate deployment path")
		}
		paths[path.ID] = true
		for _, cell := range path.Cells {
			if cells[cell].ID == "" {
				return errors.New("deployment path refers to an unknown cell")
			}
		}
	}
	return nil
}

// ValidateInput checks logical input references and excludes contradictory variable operations.
func ValidateInput(input protocol.InputSet) error {
	if !protocol.ID(input.ID) || strings.Contains(input.ID, ".") {
		return errors.New("invalid input identity")
	}
	for env, reference := range input.Variables {
		if !protocol.EnvKey(env) || !protocol.ID(reference) || strings.HasPrefix(env, "CONFIGVERITY_") {
			return errors.New("invalid environment input reference")
		}
	}
	seen := map[string]bool{}
	for _, env := range input.Unset {
		if !protocol.EnvKey(env) || strings.HasPrefix(env, "CONFIGVERITY_") || seen[env] || input.Variables[env] != "" {
			return errors.New("invalid or conflicting unset environment key")
		}
		seen[env] = true
	}
	for name, reference := range input.Files {
		if !protocol.ID(name) || !protocol.ID(reference) || name == "." || name == ".." {
			return errors.New("invalid file input reference")
		}
	}
	return nil
}

// VerifyPlan rejects a supplied plan that differs from one derived from the current contract.
func VerifyPlan(contract protocol.Contract, plan protocol.Plan) error {
	expected, err := Plan(contract)
	if err != nil {
		return err
	}
	expectedDigest, expectedErr := protocol.Digest(expected)
	actualDigest, actualErr := protocol.Digest(plan)
	if expectedErr != nil || actualErr != nil || expectedDigest != actualDigest {
		return errors.New("experiment plan does not match the contract")
	}
	return nil
}

// ReportMatrix evaluates supplied attempts, required cells, and declared relationships for a compatible plan.
func ReportMatrix(contract protocol.Contract, plan protocol.Plan, results []protocol.Result) (MatrixReport, error) {
	indexed, err := indexMatrixResults(plan, results)
	if err != nil {
		return MatrixReport{}, err
	}
	reports, aggregate, err := evaluateMatrixCells(contract, plan, indexed)
	if err != nil {
		return MatrixReport{}, err
	}
	paths, pathChecks := evaluateMatrixPaths(plan.Paths, reports)
	aggregate = append(aggregate, pathChecks...)
	sensitivity := evaluateSensitivities(contract, plan, indexed, reports)
	aggregate = append(aggregate, sensitivity...)
	attribution := attribute(contract, plan, indexed)
	return MatrixReport{Header: protocol.Document("compatibilityReport"),
		Outcome: Report("aggregate", aggregate).Outcome, Mode: contract.Mode, Cells: reports, Paths: paths,
		Sensitivity: sensitivity, Attribution: attribution}, nil
}

// indexMatrixResults rejects unknown cells, mismatched identities, and duplicate attempts before aggregation.
func indexMatrixResults(plan protocol.Plan, results []protocol.Result) (map[string][]protocol.Result, error) {
	digest, err := protocol.Digest(plan)
	if err != nil {
		return nil, err
	}
	indexed := map[string][]protocol.Result{}
	cells := map[string]protocol.Cell{}
	artifacts := map[string]string{}
	for _, cell := range plan.Cells {
		cells[cell.ID] = cell
	}
	for _, artifact := range plan.Artifacts {
		artifacts[artifact.ID] = artifact.Release
	}
	attempts := map[string]bool{}
	for _, result := range results {
		cell, exists := cells[result.Cell]
		if !exists || result.Plan != digest || cell.Artifact != result.Artifact ||
			cell.Input != result.Input || !protocol.ID(result.Attempt) || attempts[result.Attempt] ||
			!protocol.ID(result.Context) || len(indexed[result.Cell]) >= plan.Budget.Attempts {
			return nil, errors.New("result identity does not match the plan")
		}
		if _, err := time.Parse(time.RFC3339Nano, result.RecordedAt); err != nil {
			return nil, errors.New("invalid result timestamp")
		}
		if result.Snapshot != nil && (result.Snapshot.Release != artifacts[cell.Artifact] ||
			result.Snapshot.CapturePlan != cell.Capture) {
			return nil, errors.New("result snapshot is incorrectly associated")
		}
		if err := protocol.ValidateAssertions(result.Assertions); err != nil {
			return nil, err
		}
		attempts[result.Attempt] = true
		indexed[result.Cell] = append(indexed[result.Cell], result)
	}
	return indexed, nil
}

// evaluateMatrixCells evaluates each planned cell, including those for which execution evidence is absent.
func evaluateMatrixCells(contract protocol.Contract, plan protocol.Plan, indexed map[string][]protocol.Result) (
	map[string]protocol.Findings, []protocol.Finding, error) {
	reports := make(map[string]protocol.Findings)
	var aggregate []protocol.Finding
	for _, cell := range plan.Cells {
		cellReport, err := evaluateCell(contract, indexed[cell.ID], plan.Budget.Attempts)
		if err != nil {
			return nil, nil, err
		}
		reports[cell.ID] = cellReport
		if cell.Required && len(plan.Paths) == 0 {
			aggregate = append(aggregate, Check(cell.ID, cellReport.Outcome, "cell-outcome"))
		} else if cell.Required && slices.ContainsFunc(cellReport.Checks, func(check protocol.Finding) bool {
			return check.Outcome == Incomplete
		}) {
			aggregate = append(aggregate, Check(cell.ID, Incomplete, "required-cell-evidence-incomplete"))
		}
	}
	return reports, aggregate, nil
}

// evaluateMatrixPaths composes the outcomes of a path's required cells into one deployment result.
func evaluateMatrixPaths(declared []protocol.Path, reports map[string]protocol.Findings) (map[string]string, []protocol.Finding) {
	var aggregate []protocol.Finding
	paths := map[string]string{}
	for _, path := range declared {
		checks := make([]protocol.Finding, 0, len(path.Cells))
		for _, cell := range path.Cells {
			checks = append(checks, Check(cell, reports[cell].Outcome, "cell-outcome"))
		}
		outcome := Report("pathReport", checks).Outcome
		paths[path.ID] = outcome
		aggregate = append(aggregate, Check(path.ID, outcome, "path-outcome"))
	}
	return paths, aggregate
}

// evaluateCell combines independent repetitions and the mode-specific evidence required for a passing cell.
func evaluateCell(contract protocol.Contract, results []protocol.Result, required int) (protocol.Findings, error) {
	checksByAttempt := make([][]protocol.Finding, 0, len(results))
	var context string
	for i, result := range results {
		checks, err := matrixAttemptChecks(contract, result)
		if err != nil {
			return protocol.Findings{}, err
		}
		if i == 0 {
			context = result.Context
		} else if context != result.Context {
			return Report("cellReport", []protocol.Finding{Check("execution", Incomplete, "inconsistent-attempts")}), nil
		}
		checksByAttempt = append(checksByAttempt, checks)
	}
	combined := combineChecks(checksByAttempt)
	if len(results) < required {
		combined = append(combined, Check("execution", Incomplete, "missing-required-attempts"))
	}
	return Report("cellReport", combined), nil
}

// matrixAttemptChecks validates and evaluates the evidence from one repetition.
func matrixAttemptChecks(contract protocol.Contract, result protocol.Result) ([]protocol.Finding, error) {
	var checks []protocol.Finding
	switch result.Status {
	case "completed":
		checks = matrixBehavior(contract, result)
	case "startupFailure":
		checks = append(matrixBehavior(contract, result), Check("execution.startup", Violation, "application-startup-failed"))
	case "infrastructureFailure", "timeout", "canceled", "missingEvidence", "invalidEvidence":
		checks = []protocol.Finding{Check("execution", Incomplete, result.Status)}
	default:
		return nil, errors.New("invalid experiment status")
	}
	if err := protocol.ValidateSnapshotAssociation(contract.Mode, result); err != nil {
		return nil, err
	}
	if result.Snapshot != nil {
		report, err := Permanent(contract, *result.Snapshot)
		if err != nil {
			return nil, err
		}
		checks = append(checks, report.Checks...)
	} else if len(contract.Observations) > 0 || len(contract.Rules) > 0 {
		checks = append(checks, Check("snapshot", Incomplete, "snapshot-unavailable"))
	}
	return Report("cellReport", checks).Checks, nil
}

// matrixBehavior projects assertion outcomes across attempts without treating disagreement as a pass.
func matrixBehavior(contract protocol.Contract, result protocol.Result) []protocol.Finding {
	checks := Behavior(contract.Assertions, result.Assertions)
	for index := range checks {
		checks[index].ID = "assertion." + checks[index].ID
	}
	return checks
}

// combineChecks preserves violations even when adjacent evidence remains incomplete.
func combineChecks(attempts [][]protocol.Finding) []protocol.Finding {
	type counted struct {
		value protocol.Finding
		count int
	}
	seen := map[protocol.Finding]int{}
	for _, checks := range attempts {
		for _, check := range checks {
			seen[check]++
		}
	}
	unique := map[string]counted{}
	for check, count := range seen {
		if current, exists := unique[check.ID]; !exists {
			unique[check.ID] = counted{check, count}
		} else {
			current.count = -1
			unique[check.ID] = current
		}
	}
	combined := make([]protocol.Finding, 0, len(unique))
	for id, entry := range unique {
		if entry.count == len(attempts) {
			combined = append(combined, entry.value)
		} else {
			combined = append(combined, Check(id, Incomplete, "inconsistent-attempts"))
		}
	}
	return combined
}
