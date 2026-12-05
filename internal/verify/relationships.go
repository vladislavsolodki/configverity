package verify

import (
	"errors"
	"slices"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// validateRelations checks that sensitivity links name two distinct cells and
// attribution grids compare the same inputs across two different artifacts.
func validateRelations(contract protocol.Contract, plan protocol.Plan, cells map[string]protocol.Cell) error {
	specs := observationSpecs(contract)
	seen := map[string]bool{}
	for _, link := range plan.Sensitivities {
		if !protocol.ID(link.ID) || seen[link.ID] || cells[link.Before].ID == "" || cells[link.After].ID == "" ||
			link.Before == link.After {
			return errors.New("invalid sensitivity experiment relationship")
		}
		seen[link.ID] = true
		if err := validateSensitivity(link, specs[link.Observation], contract.Assertions); err != nil {
			return err
		}
	}
	for _, grid := range plan.Attribution {
		a, b := cells[grid.PreviousBaseline], cells[grid.PreviousCandidate]
		c, d := cells[grid.CandidateBaseline], cells[grid.CandidateChanged]
		if !protocol.ID(grid.ID) || seen[grid.ID] || a.ID == "" || b.ID == "" || c.ID == "" || d.ID == "" ||
			a.Artifact != b.Artifact || c.Artifact != d.Artifact || a.Artifact == c.Artifact ||
			a.Input != c.Input || b.Input != d.Input || a.Input == b.Input {
			return errors.New("invalid attribution grid")
		}
		seen[grid.ID] = true
	}
	return nil
}

// validateSensitivity checks the operator and its declared observation, assertion or literal before any comparison.
func validateSensitivity(link protocol.Sensitivity, spec protocol.ObservationSpec, assertions []protocol.AssertionSpec) error {
	switch link.Operator {
	case "changed", "unchanged", "activationChanged":
		if spec.ID == "" || link.Assertion != "" || len(link.Value) != 0 ||
			link.Operator == "activationChanged" && spec.Type != "activation" {
			return errors.New("invalid sensitivity observation")
		}
	case "equals":
		if _, err := protocol.Normalize(spec.Type, link.Value); spec.Export != "value" || link.Assertion != "" || err != nil {
			return errors.New("invalid sensitivity expectation")
		}
	case "assertion":
		if link.Observation != "" || len(link.Value) != 0 || !slices.ContainsFunc(assertions,
			func(spec protocol.AssertionSpec) bool { return spec.ID == link.Assertion }) {
			return errors.New("invalid sensitivity assertion")
		}
	case "permanent":
		if link.Observation != "" || link.Assertion != "" || len(link.Value) != 0 {
			return errors.New("invalid sensitivity permanent requirement")
		}
	default:
		return errors.New("unsupported sensitivity relationship")
	}
	return nil
}

// evaluateSensitivities requires comparable repeated evidence on both sides before judging a relationship.
func evaluateSensitivities(contract protocol.Contract, plan protocol.Plan, results map[string][]protocol.Result,
	reports map[string]protocol.Findings) []protocol.Finding {
	checks := make([]protocol.Finding, 0, len(plan.Sensitivities))
	specs := observationSpecs(contract)
	for _, link := range plan.Sensitivities {
		outcome := Incomplete
		left, right := results[link.Before], results[link.After]
		if attemptsComparable(plan.Budget.Attempts, left, right) {
			outcome = sensitivityOutcome(contract, link, specs[link.Observation], left, right, reports)
		}
		checks = append(checks, Check(link.ID, outcome, "sensitivity-relationship"))
	}
	return checks
}

// sensitivityOutcome evaluates the selected relationship using consensus from the relevant evidence source.
func sensitivityOutcome(contract protocol.Contract, link protocol.Sensitivity, spec protocol.ObservationSpec, left, right []protocol.Result,
	reports map[string]protocol.Findings) string {
	switch link.Operator {
	case "assertion":
		outcomes := []string{assertionStatus(left, link.Assertion), assertionStatus(right, link.Assertion)}
		if slices.Contains(outcomes, "fail") {
			return Violation
		}
		if outcomes[0] == "pass" && outcomes[1] == "pass" {
			return Pass
		}
	case "permanent":
		return permanentSensitivity(contract, append(slices.Clone(left), right...))
	default:
		a, aOK := observationConsensus(left, spec)
		b, bOK := observationConsensus(right, spec)
		if !aOK || !bOK || reports[link.Before].Outcome == Incomplete || reports[link.After].Outcome == Incomplete {
			return Incomplete
		}
		if link.Operator == "equals" {
			expected, _ := protocol.Normalize(spec.Type, link.Value)
			return decide(link.ID, protocol.Equal(b, expected), Violation, "").Outcome
		}
		unchanged := protocol.Equal(a, b)
		return decide(link.ID, unchanged == (link.Operator == "unchanged"), Violation, "").Outcome
	}
	return Incomplete
}

// permanentSensitivity checks all supplied captures against the contract's permanent rules.
func permanentSensitivity(contract protocol.Contract, results []protocol.Result) string {
	checks := []protocol.Finding{}
	for _, item := range results {
		if item.Snapshot == nil {
			return Incomplete
		}
		report, err := Permanent(contract, *item.Snapshot)
		if err != nil {
			return Incomplete
		}
		checks = append(checks, report.Checks...)
	}
	return Report("permanentSensitivity", checks).Outcome
}

// assertionStatus returns a status only when all supplied results report the same outcome.
func assertionStatus(results []protocol.Result, id string) string {
	status := ""
	for _, item := range results {
		index := slices.IndexFunc(item.Assertions, func(assertion protocol.Assertion) bool { return assertion.ID == id })
		if index < 0 || status != "" && item.Assertions[index].Outcome != status {
			return ""
		}
		status = item.Assertions[index].Outcome
	}
	return status
}

// attemptsComparable requires complete independent repetitions under one shared runner
// context before any cross-cell relationship can be evaluated.
func attemptsComparable(attempts int, cells ...[]protocol.Result) bool {
	context := ""
	for _, cell := range cells {
		if len(cell) != attempts {
			return false
		}
		for _, item := range cell {
			if item.Status != "completed" || context != "" && item.Context != context {
				return false
			}
			context = item.Context
		}
	}
	return true
}

// observationConsensus compares normalized values across attempts. A presence-only
// declaration can use a protected state without accessing the underlying value.
func observationConsensus(results []protocol.Result, spec protocol.ObservationSpec) (any, bool) {
	var stable any
	for index, item := range results {
		if item.Snapshot == nil {
			return nil, false
		}
		at := slices.IndexFunc(item.Snapshot.Observations, func(observation protocol.Observation) bool {
			return observation.ID == spec.ID
		})
		if at < 0 {
			return nil, false
		}
		observation := item.Snapshot.Observations[at]
		var value any
		if spec.Export == "presence" && slices.Contains([]string{"present", "missing", "null", "protected"}, observation.State) {
			value = observation.State != "missing"
		} else if observation.State == "present" {
			value, _ = protocol.Normalize(spec.Type, observation.Value)
		}
		if value == nil || index > 0 && !protocol.Equal(stable, value) {
			return nil, false
		}
		stable = value
	}
	return stable, stable != nil
}

// attribute evaluates the requested two-artifact, two-input grids from compatible attempts.
func attribute(contract protocol.Contract, plan protocol.Plan, results map[string][]protocol.Result) map[string]map[string]string {
	if len(plan.Attribution) == 0 {
		return nil
	}
	report := map[string]map[string]string{}
	for _, grid := range plan.Attribution {
		cells := [][]protocol.Result{results[grid.PreviousBaseline], results[grid.PreviousCandidate],
			results[grid.CandidateBaseline], results[grid.CandidateChanged]}
		report[grid.ID] = attributeGrid(contract, cells, attemptsComparable(plan.Budget.Attempts, cells...))
	}
	return report
}

// attributeGrid classifies each observation and assertion separately within a controlled grid.
func attributeGrid(contract protocol.Contract, cells [][]protocol.Result, controlled bool) map[string]string {
	matches := map[string]string{}
	for _, spec := range contract.Observations {
		matches[spec.ID] = gridPattern(cells, controlled, func(results []protocol.Result) (any, bool) {
			return observationConsensus(results, spec)
		})
	}
	for _, assertion := range contract.Assertions {
		matches["assertion."+assertion.ID] = gridPattern(cells, controlled, func(results []protocol.Result) (any, bool) {
			outcome := assertionStatus(results, assertion.ID)
			return outcome, outcome == "pass" || outcome == "fail"
		})
	}
	return matches
}

// gridPattern requires known consensus in every cell before classifying a change along either axis.
func gridPattern(cells [][]protocol.Result, controlled bool, consensus func([]protocol.Result) (any, bool)) string {
	if !controlled {
		return "inconclusive"
	}
	values := make([]any, 0, len(cells))
	for _, cell := range cells {
		value, known := consensus(cell)
		if !known {
			return "inconclusive"
		}
		values = append(values, value)
	}
	return attributionPattern(values)
}

// attributionPattern classifies changes along both axes of a controlled 2-by-2
// grid. The labels describe the observed pattern in those cells.
func attributionPattern(values []any) string {
	version0, version1 := !protocol.Equal(values[0], values[2]), !protocol.Equal(values[1], values[3])
	input0, input1 := !protocol.Equal(values[0], values[1]), !protocol.Equal(values[2], values[3])
	switch {
	case version0 != version1 || input0 != input1:
		return "interaction"
	case version0 && input0:
		return "both_associated"
	case version0:
		return "version_associated"
	case input0:
		return "input_associated"
	default:
		return "unchanged"
	}
}
