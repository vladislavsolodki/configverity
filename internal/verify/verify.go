// Package verify evaluates configured obligations against supplied evidence without launching the application.
package verify

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

const (
	// Pass means the observed evidence satisfied the check.
	Pass = "pass"
	// Violation means valid evidence confirmed a failure.
	Violation = "violation"
	// Incomplete means the available evidence cannot establish an outcome.
	Incomplete = "incomplete"
)

// Report sorts checks in place for deterministic output and aggregates their outcomes.
// A confirmed violation takes precedence over incomplete evidence.
func Report(kind string, checks []protocol.Finding) protocol.Findings {
	if checks == nil {
		checks = []protocol.Finding{}
	}
	slices.SortFunc(checks, func(a, b protocol.Finding) int {
		if order := strings.Compare(a.ID, b.ID); order != 0 {
			return order
		}
		return strings.Compare(a.Reason, b.Reason)
	})
	outcome := Pass
	for _, check := range checks {
		if check.Outcome == Violation {
			outcome = Violation
			break
		}
		if check.Outcome == Incomplete {
			outcome = Incomplete
		}
	}
	return protocol.Findings{Header: protocol.Document(kind), Outcome: outcome, Checks: checks}
}

// Check constructs a report entry from its stable ID, outcome, and reason.
func Check(id, outcome, reason string) protocol.Finding {
	return protocol.Finding{ID: id, Outcome: outcome, Reason: reason}
}

// Snapshot checks identity and capture scope against the contract and indexes admitted observations.
func Snapshot(contract protocol.Contract, snapshot protocol.Snapshot) (map[string]protocol.Observation, error) {
	if err := protocol.ValidateSnapshot(snapshot); err != nil {
		return nil, err
	}
	if snapshot.Application != contract.Application || snapshot.Environment != contract.Environment {
		return nil, errors.New("snapshot application or environment does not match the contract")
	}
	capture, err := protocol.MakeCapture(contract, snapshot.Release)
	if err != nil {
		return nil, err
	}
	digest, err := protocol.Digest(capture)
	if err != nil || digest != snapshot.CapturePlan {
		return nil, errors.New("snapshot capture plan does not match the contract")
	}
	expected := make(map[string]protocol.CaptureObservation)
	for _, definition := range capture.Observations {
		expected[definition.ID] = definition
	}
	observations := make(map[string]protocol.Observation)
	for _, observation := range snapshot.Observations {
		definition, exists := expected[observation.ID]
		if !exists || definition.Kind != observation.Kind || definition.Type != observation.Type ||
			(definition.Export != "value" && observation.State == "present") {
			return nil, errors.New("snapshot contains incompatible observation evidence")
		}
		observations[observation.ID] = observation
	}
	return observations, nil
}

// Permanent checks required observations and applicable rules against one compatible snapshot.
func Permanent(contract protocol.Contract, snapshot protocol.Snapshot) (protocol.Findings, error) {
	observations, err := Snapshot(contract, snapshot)
	if err != nil {
		return protocol.Findings{}, err
	}
	checks := make([]protocol.Finding, 0)
	for _, definition := range contract.Observations {
		if !definition.Required {
			continue
		}
		item := observations[definition.ID]
		present := item.State == "present" || (definition.Export != "value" && item.State == "protected")
		checks = append(checks, decide("observation."+definition.ID, present,
			Incomplete, "required-observation-unavailable"))
	}
	for _, rule := range contract.Rules {
		if rule.Instance != "" && rule.Instance != snapshot.Instance ||
			rule.Environment != "" && rule.Environment != snapshot.Environment {
			continue
		}
		checks = append(checks, evaluate(rule, snapshot, observations))
	}
	return Report("verificationReport", checks), nil
}

// decide projects a conclusive predicate into the finding vocabulary used by reports.
func decide(id string, match bool, failure, reason string) protocol.Finding {
	if match {
		return Check(id, Pass, "")
	}
	return Check(id, failure, reason)
}

// evaluate applies the rule to selected observations while preserving unavailable evidence as incomplete.
func evaluate(rule protocol.Rule, snapshot protocol.Snapshot, observations map[string]protocol.Observation) protocol.Finding {
	item := observations[rule.Observation]
	unknown := Check(rule.ID, Incomplete, "required-evidence-unavailable")
	switch rule.Operator {
	case "activeProfile", "forbidProfile":
		if !snapshot.ProfilesKnown {
			return unknown
		}
		profile, _ := protocol.Normalize("identity", rule.Value)
		hasProfile := slices.Contains(snapshot.ActiveProfiles, profile.(string))
		return decide(rule.ID, hasProfile == (rule.Operator == "activeProfile"), Violation, "profile-requirement")
	case "present", "absent":
		if item.State == "" || item.State == "unavailable" {
			return unknown
		}
		isPresent := item.State != "missing"
		return decide(rule.ID, isPresent == (rule.Operator == "present"), Violation, "presence-requirement")
	case "sourceIn":
		if item.Source == "" || item.Provenance != "available" {
			return unknown
		}
		return decide(rule.ID, allowed("identity", item.Source, rule.Allowed), Violation, "source-requirement")
	default:
		return evaluateValueRule(rule, item, observations[rule.Other], unknown)
	}
}

// evaluateValueRule requires observed typed values before comparing them. Protected or missing
// evidence cannot satisfy a value predicate.
func evaluateValueRule(rule protocol.Rule, item, other protocol.Observation, unknown protocol.Finding) protocol.Finding {
	if item.State != "present" {
		return unknown
	}
	actual, _ := protocol.Normalize(item.Type, item.Value)
	if rule.Operator == "in" {
		return decide(rule.ID, allowed(item.Type, actual, rule.Allowed), Violation, "allowed-value-requirement")
	}
	var expected any
	if rule.Other != "" {
		if other.State != "present" {
			return unknown
		}
		expected, _ = protocol.Normalize(item.Type, other.Value)
	} else {
		expected, _ = protocol.Normalize(item.Type, rule.Value)
	}
	switch rule.Operator {
	case "eq", "sameAs":
		return decide(rule.ID, protocol.Equal(actual, expected), Violation, "equality-requirement")
	case "min", "greaterOrEqual", "max", "lessOrEqual":
		order, valid := protocol.Order(actual, expected)
		if !valid {
			return unknown
		}
		greater := rule.Operator == "min" || rule.Operator == "greaterOrEqual"
		return decide(rule.ID, (greater && order >= 0) || (!greater && order <= 0), Violation, "ordering-requirement")
	}
	return unknown
}

// allowed checks the normalized observed value against the rule's permitted candidates.
func allowed(kind string, value any, choices []json.RawMessage) bool {
	for _, raw := range choices {
		normalized, err := protocol.Normalize(kind, raw)
		if err == nil && protocol.Equal(value, normalized) {
			return true
		}
	}
	return false
}

// Compare evaluates differences between compatible snapshots by logical observation ID.
func Compare(contract protocol.Contract, previous, candidate protocol.Snapshot) (protocol.Findings, error) {
	left, err := Snapshot(contract, previous)
	if err != nil {
		return protocol.Findings{}, err
	}
	right, err := Snapshot(contract, candidate)
	if err != nil {
		return protocol.Findings{}, err
	}
	checks := make([]protocol.Finding, 0, len(contract.Observations))
	for _, definition := range contract.Observations {
		a, b := left[definition.ID], right[definition.ID]
		outcome, reason := Difference(definition, a, b)
		checks = append(checks, Check(definition.ID, outcome, reason))
	}
	return Report("comparisonReport", checks), nil
}

// Difference compares one logical observation pair, keeping unverifiable changes distinct from equivalence.
func Difference(definition protocol.ObservationSpec, a, b protocol.Observation) (string, string) {
	if a.State == "" || b.State == "" {
		return Incomplete, "unmapped-or-missing-observation"
	}
	if a.State == "unavailable" || b.State == "unavailable" || a.State == "invalid" || b.State == "invalid" {
		return Incomplete, "value-unavailable"
	}
	if definition.Export == "presence" {
		if (a.State == "missing") != (b.State == "missing") {
			return Violation, "presence-changed"
		}
		if a.Source != b.Source {
			return Violation, "source-changed"
		}
		return Pass, "presence-equivalent"
	}
	if a.State != b.State {
		return Violation, "state-changed"
	}
	if a.State == "protected" {
		return Incomplete, "value-protected"
	}
	if a.State == "present" {
		left, _ := protocol.Normalize(a.Type, a.Value)
		right, _ := protocol.Normalize(b.Type, b.Value)
		if !protocol.Equal(left, right) {
			return Violation, "value-changed"
		}
	}
	if a.Source != b.Source {
		return Violation, "source-changed"
	}
	return Pass, "equivalent"
}

// Behavior projects declared assertions onto the available behavioral evidence.
func Behavior(specs []protocol.AssertionSpec, assertions []protocol.Assertion) []protocol.Finding {
	indexed := map[string]string{}
	for _, assertion := range assertions {
		indexed[assertion.ID] = assertion.Outcome
	}
	var output []protocol.Finding
	for _, spec := range specs {
		switch indexed[spec.ID] {
		case "pass":
			output = append(output, Check(spec.ID, Pass, ""))
		case "fail":
			output = append(output, Check(spec.ID, Violation, "assertion-failed"))
		default:
			if spec.Required {
				output = append(output, Check(spec.ID, Incomplete, "assertion-evidence-unavailable"))
			}
		}
	}
	return output
}
