// Package isolation reduces declared change groups under a finite experiment budget
// and records enough evidence to validate a verified reproducer.
package isolation

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Request declares the baseline, atomic changes, failure predicate, and budget for isolation.
type Request struct {
	protocol.Header
	Artifact protocol.Artifact `json:"artifact"`
	Baseline protocol.InputSet `json:"baseline"`
	Changes  []protocol.Change `json:"changes"`
	Target   string            `json:"target"`
	Category string            `json:"category"`
	Budget   protocol.Budget   `json:"budget"`
}

// ExperimentProbe records the outcome for one admissible or rejected selection of change groups.
type ExperimentProbe struct {
	Changes []string `json:"changes"`
	Outcome string   `json:"outcome"`
}

// Report describes the retained changes and supporting probes bound to a specific contract and request.
type Report struct {
	protocol.Header
	Outcome    string            `json:"outcome"`
	Experiment string            `json:"experiment"`
	Target     string            `json:"target"`
	Category   string            `json:"category"`
	Original   int               `json:"originalCount"`
	Retained   []string          `json:"retained"`
	Probes     []ExperimentProbe `json:"probes"`
}

// Validate checks the failure target, experiment budget, and change dependencies before execution.
func Validate(contract protocol.Contract, request Request) error {
	if !protocol.ID(request.Artifact.ID) || !protocol.ID(request.Artifact.Release) || !protocol.ID(request.Target) ||
		(request.Artifact.Digest != "" && !protocol.IsDigest(request.Artifact.Digest)) || len(request.Changes) == 0 {
		return errors.New("invalid isolation artifact, changes, or target")
	}
	if err := verify.ValidateInput(request.Baseline); err != nil {
		return err
	}
	if request.Budget.MaxExperiments < 2 || request.Budget.MaxExperiments > 1000 || request.Budget.Attempts < 1 ||
		request.Budget.Attempts > 10 || request.Budget.TimeoutMillis < 1 || request.Budget.TotalMillis < request.Budget.TimeoutMillis ||
		request.Budget.TotalMillis > 86400000 {
		return errors.New("invalid isolation budget")
	}
	if err := validateTarget(contract, request); err != nil {
		return err
	}
	if err := validateChangeGroups(request.Changes); err != nil {
		return err
	}
	_, err := Materialize(request, allGroups(request))
	return err
}

// validateTarget permits only a named contract rule or required behavioral assertion.
func validateTarget(contract protocol.Contract, request Request) error {
	switch request.Category {
	case "assertion":
		if !slices.ContainsFunc(contract.Assertions, func(spec protocol.AssertionSpec) bool {
			return spec.ID == request.Target && spec.Required
		}) {
			return errors.New("unknown required assertion target")
		}
	case "rule":
		if !slices.ContainsFunc(contract.Rules, func(spec protocol.Rule) bool { return spec.ID == request.Target }) {
			return errors.New("unknown permanent requirement target")
		}
	default:
		return errors.New("unsupported isolation predicate category")
	}
	return nil
}

// validateChangeGroups requires dependencies to refer to earlier groups, which fixes the application order and prevents cycles.
func validateChangeGroups(changes []protocol.Change) error {
	seen := map[string]bool{}
	for _, change := range changes {
		if !protocol.ID(change.ID) || seen[change.ID] || len(change.Actions) == 0 {
			return errors.New("invalid or duplicate atomic change group")
		}
		for _, dependency := range change.After {
			if !seen[dependency] {
				return errors.New("change dependencies must name earlier declared groups")
			}
		}
		seen[change.ID] = true
	}
	return nil
}

// allGroups preserves declaration order so a complete probe applies dependencies before dependents.
func allGroups(request Request) []string {
	ids := make([]string, 0, len(request.Changes))
	for _, change := range request.Changes {
		ids = append(ids, change.ID)
	}
	return ids
}

// Materialize applies selected groups to a fresh copy of the baseline. A group whose
// prerequisite is absent or whose actions conflict cannot become a test input.
func Materialize(request Request, ids []string) (protocol.InputSet, error) {
	input := request.Baseline
	input.Variables = make(map[string]string)
	input.Files = make(map[string]string)
	maps.Copy(input.Variables, request.Baseline.Variables)
	maps.Copy(input.Files, request.Baseline.Files)
	input.Unset = slices.Clone(request.Baseline.Unset)
	used := map[string]bool{}
	for _, change := range request.Changes {
		if !slices.Contains(ids, change.ID) {
			continue
		}
		for _, dependency := range change.After {
			if !slices.Contains(ids, dependency) {
				return protocol.InputSet{}, errors.New("inadmissible subset")
			}
		}
		for _, action := range change.Actions {
			if err := apply(&input, action, used); err != nil {
				return protocol.InputSet{}, err
			}
		}
	}
	return input, verify.ValidateInput(input)
}

// apply updates a prepared input copy and rejects a second action that targets the same destination.
func apply(input *protocol.InputSet, action protocol.Action, used map[string]bool) error {
	kind, _ := strings.CutSuffix(action.Operation, "Add")
	kind, _ = strings.CutSuffix(kind, "Change")
	kind, _ = strings.CutSuffix(kind, "Remove")
	kind, _ = strings.CutSuffix(kind, "Replace")
	key := kind + "." + action.Target
	if used[key] {
		return errors.New("overlapping or conflicting change targets")
	}
	used[key] = true
	switch action.Operation {
	case "envAdd", "envChange", "envRemove":
		_, exists := input.Variables[action.Target]
		if !protocol.EnvKey(action.Target) || strings.HasPrefix(action.Target, "CONFIGVERITY_") ||
			exists == (action.Operation == "envAdd") {
			return errors.New("invalid environment change")
		}
		if action.Operation == "envRemove" {
			if action.Reference != "" {
				return errors.New("removal cannot carry an input reference")
			}
			delete(input.Variables, action.Target)
			input.Unset = append(input.Unset, action.Target)
			return nil
		}
		input.Unset = slices.DeleteFunc(input.Unset, func(value string) bool { return value == action.Target })
		input.Variables[action.Target] = action.Reference
	case "fileAdd", "fileReplace":
		_, exists := input.Files[action.Target]
		if exists == (action.Operation == "fileAdd") {
			return errors.New("invalid file replacement or overlay")
		}
		input.Files[action.Target] = action.Reference
	default:
		return errors.New("unsupported input change")
	}
	return nil
}

// Run checks the baseline and complete change set before attempting reduction.
// A verified 1-minimal claim requires a final check of every admissible single-group removal.
func Run(ctx context.Context, contract protocol.Contract, runner execution.Runner, request Request, progress *Progress) (Report, error) {
	report := Report{Header: protocol.Document("isolationReport"), Outcome: "inconclusive", Target: request.Target,
		Category: request.Category, Original: len(request.Changes), Retained: []string{}, Probes: []ExperimentProbe{}}
	digest, err := experimentIdentity(contract, request)
	if err != nil {
		return report, err
	}
	report.Experiment = digest
	captureDigest, err := captureIdentity(contract, request.Artifact.Release)
	if err != nil {
		return report, err
	}
	active, cancel := context.WithTimeout(ctx, time.Duration(request.Budget.TotalMillis)*time.Millisecond)
	defer cancel()
	session := probeSession{ctx: active, progress: progress, limit: request.Budget.MaxExperiments, memo: map[string]string{},
		run: func(groups []string) string {
			return Probe(active, contract, runner, request, groups, digest, captureDigest)
		},
		probes: report.Probes}
	report = isolationReport(report, allGroups(request), &session)
	return report, session.err
}

// experimentIdentity binds the contract and complete isolation request so evidence cannot be reused for a different predicate or input.
func experimentIdentity(contract protocol.Contract, request Request) (string, error) {
	return protocol.Digest(struct {
		Contract protocol.Contract `json:"contract"`
		Request  Request           `json:"request"`
	}{contract, request})
}

// captureIdentity derives the release-scoped capture digest only for modes that use configuration evidence.
func captureIdentity(contract protocol.Contract, release string) (string, error) {
	capture, err := protocol.MakeCapture(contract, release)
	if err != nil {
		return "", err
	}
	return protocol.Digest(capture)
}

// probeSession coordinates cached probe outcomes, the remaining budget, and optional resume evidence.
type probeSession struct {
	ctx      context.Context
	progress *Progress
	limit    int
	run      func([]string) string
	probes   []ExperimentProbe
	memo     map[string]string
	err      error
}

// probe records each selected subset once and reserves fresh execution for subsets that fit the current budget.
func (session *probeSession) probe(groups []string) string {
	key := strings.Join(groups, ",")
	if known, exists := session.memo[key]; exists {
		return known
	}
	if session.err != nil || len(session.probes) >= session.limit || session.ctx.Err() != nil {
		return "unverified"
	}
	outcome, err := session.evaluate(groups)
	if err != nil {
		session.err = err
		return "execution_error"
	}
	if outcome != "inadmissible" {
		session.probes = append(session.probes, ExperimentProbe{Changes: append([]string{}, groups...), Outcome: outcome})
	}
	session.memo[key] = outcome
	return outcome
}

// evaluate consults compatible saved evidence before invoking the runner for a subset.
func (session *probeSession) evaluate(groups []string) (string, error) {
	outcome, err := session.progress.load(groups)
	if err != nil || outcome != "" {
		return outcome, err
	}
	outcome = session.run(groups)
	return outcome, session.progress.save(ExperimentProbe{Changes: append([]string{}, groups...), Outcome: outcome})
}

// isolationReport requires a clean baseline and confirmed failure under all changes before reducing the input.
func isolationReport(report Report, all []string, session *probeSession) Report {
	baseline, candidate := session.probe(nil), session.probe(all)
	if baseline == "not_reproduced" && candidate == "reproduced" && session.err == nil {
		report.Retained = minimize(all, session.probe)
		report.Outcome = reproductionOutcome(all, report.Retained, session.probe)
	}
	if session.err != nil || baseline == "execution_error" || candidate == "execution_error" {
		report.Outcome = "execution_error"
	}
	report.Probes = session.probes
	return report
}

// minimize uses chunk reduction first, then restarts single-group removal after each confirmed improvement.
func minimize(best []string, probe func([]string) string) []string {
	for granularity := 2; granularity < len(best); {
		candidate := reduce(best, granularity, probe)
		if candidate != nil {
			best = candidate
			granularity = max(2, granularity-1)
		} else {
			granularity = min(len(best), granularity*2)
		}
	}
	for {
		shorter := removeOne(best, probe)
		if shorter == nil {
			return best
		}
		best = shorter
	}
}

// reproductionOutcome verifies local minimality. An inconclusive removal cannot count as
// evidence that the removed group is necessary.
func reproductionOutcome(all, best []string, probe func([]string) string) string {
	minimal := true
	for i := range best {
		without := slices.Delete(slices.Clone(best), i, i+1)
		outcome := probe(without)
		minimal = minimal && (outcome == "not_reproduced" || outcome == "different_failure" || outcome == "inadmissible")
	}
	switch {
	case minimal:
		return "verified_1_minimal"
	case len(best) < len(all):
		return "confirmed_reduced"
	default:
		return "confirmed_original"
	}
}

// reduce tries chunks and then complements. Neither direction assumes the failure
// predicate is monotonic under addition or removal of changes.
func reduce(groups []string, granularity int, probe func([]string) string) []string {
	size := (len(groups) + granularity - 1) / granularity
	for start := 0; start < len(groups); start += size {
		end := min(len(groups), start+size)
		chunk := groups[start:end]
		if len(chunk) < len(groups) && probe(chunk) == "reproduced" {
			return chunk
		}
	}
	for start := 0; start < len(groups); start += size {
		end := min(len(groups), start+size)
		complement := slices.Delete(slices.Clone(groups), start, end)
		if len(complement) > 0 && probe(complement) == "reproduced" {
			return complement
		}
	}
	return nil
}

// removeOne tries omissions without mutating the retained set and accepts only reproduction of the selected failure.
func removeOne(groups []string, probe func([]string) string) []string {
	start := 0
	if len(groups) == 2 {
		start = 1
	}
	for step := range groups {
		i := (start + step) % len(groups)
		remaining := slices.Delete(slices.Clone(groups), i, i+1)
		if probe(remaining) == "reproduced" {
			return remaining
		}
	}
	return nil
}

// Probe runs independent attempts for an admissible selection. Disagreement across
// completed classifications is inconclusive rather than proof of reproduction.
func Probe(ctx context.Context, contract protocol.Contract, runner execution.Runner, request Request, groups []string,
	digest, capture string) string {
	input, err := Materialize(request, groups)
	if err != nil {
		return "inadmissible"
	}
	before := ""
	for range request.Budget.Attempts {
		attempt, stop := context.WithTimeout(ctx, time.Duration(request.Budget.TimeoutMillis)*time.Millisecond)
		result, err := execution.Run(attempt, runner, execution.Experiment{Contract: contract, Plan: digest, Artifact: request.Artifact,
			Input: input, Cell: protocol.Cell{ID: "isolation", Capture: capture}})
		stop()
		if err != nil || result.Status == "infrastructureFailure" {
			return "execution_error"
		}
		outcome := classify(contract, request, result)
		if before != "" && before != outcome {
			return "inconclusive"
		}
		before = outcome
	}
	return before
}

// classify requires complete evidence and separates failure of the named target from other violations.
func classify(contract protocol.Contract, request Request, result protocol.Result) string {
	if result.Status != "completed" && result.Status != "startupFailure" {
		return "inconclusive"
	}
	behavior := verify.Behavior(contract.Assertions, result.Assertions)
	configuration, complete := configurationFindings(contract, result.Snapshot)
	if !complete {
		return "inconclusive"
	}
	all := append(slices.Clone(behavior), configuration...)
	if slices.ContainsFunc(all, func(check protocol.Finding) bool { return check.Outcome == verify.Incomplete }) {
		return "inconclusive"
	}
	appropriate := behavior
	if request.Category == "rule" {
		appropriate = configuration
	}
	index := slices.IndexFunc(appropriate, func(check protocol.Finding) bool { return check.ID == request.Target })
	if index < 0 {
		return "inconclusive"
	}
	if appropriate[index].Outcome == verify.Violation {
		return "reproduced"
	}
	if result.Status == "startupFailure" || slices.ContainsFunc(all, func(item protocol.Finding) bool { return item.Outcome == verify.Violation }) {
		return "different_failure"
	}
	return "not_reproduced"
}

// configurationFindings requires a usable snapshot when configuration participates in the selected mode.
func configurationFindings(contract protocol.Contract, snapshot *protocol.Snapshot) ([]protocol.Finding, bool) {
	if len(contract.Rules) == 0 && len(contract.Observations) == 0 {
		return nil, true
	}
	if snapshot == nil {
		return nil, false
	}
	report, err := verify.Permanent(contract, *snapshot)
	return report.Checks, err == nil
}
