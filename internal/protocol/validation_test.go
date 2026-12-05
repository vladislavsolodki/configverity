package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

// Invalid combinations are rejected before evidence can be requested or used under the contract.
func TestContractValidationRejectsInvalidDeclarations(t *testing.T) {
	for _, trial := range invalidContracts() {
		t.Run(trial.name, func(t *testing.T) {
			contract := validationContract()
			trial.change(&contract)
			if err := ValidateContract(contract); err == nil {
				t.Fatal("invalid declaration accepted")
			}
		})
	}
}

// contractTrial describes one mutation of an otherwise valid contract.
type contractTrial struct {
	name   string
	change func(*Contract)
}

// invalidContracts enumerates single-field mutations that the contract validator must reject.
func invalidContracts() []contractTrial {
	tooLarge := 256
	return []contractTrial{
		{"application", func(c *Contract) { c.Application = "bad identity" }},
		{"observation kind", func(c *Contract) { c.Observations[0].Kind = "unknown" }},
		{"duplicate observation", func(c *Contract) { c.Observations = append(c.Observations, c.Observations[0]) }},
		{"binding release", func(c *Contract) { c.Observations[0].Bindings = map[string]string{"bad release": "key"} }},
		{"empty binding", func(c *Contract) { c.Observations[0].Bindings["*"] = "" }},
		{"control in binding", func(c *Contract) { c.Observations[0].Bindings["*"] = "routing\tkey" }},
		{"long binding", func(c *Contract) { c.Observations[0].Bindings["*"] = strings.Repeat("x", 513) }},
		{"unknown assertion source", func(c *Contract) { c.Assertions = []AssertionSpec{{ID: "test", Source: "invalid"}} }},
		{"exit code", func(c *Contract) { c.Assertions = []AssertionSpec{{ID: "test", Source: "exit", Exit: &tooLarge}} }},
		{"missing exit code", func(c *Contract) { c.Assertions = []AssertionSpec{{ID: "test", Source: "exit"}} }},
		{"junit without test mapping", func(c *Contract) { c.Assertions = []AssertionSpec{{ID: "test", Source: "junit"}} }},
		{"invalid junit mapping", func(c *Contract) {
			c.Assertions = []AssertionSpec{{ID: "test", Source: "junit", Tests: map[string]string{"*": "\x7f"}}}
		}},
		{"unknown observation rule", func(c *Contract) { c.Rules[0].Observation = "unselected" }},
		{"unknown operator", func(c *Contract) { c.Rules[0].Operator = "unknown" }},
		{"malformed profile rule", func(c *Contract) { c.Rules[0].Operator = "activeProfile" }},
		{"empty source set", func(c *Contract) { c.Rules[0].Operator, c.Rules[0].Value = "sourceIn", nil }},
		{"duplicate sources", func(c *Contract) {
			c.Rules[0] = Rule{ID: "origin", Observation: "timeout", Operator: "sourceIn", Allowed: rawValues(`"environment"`, `"environment"`)}
		}},
		{"empty allowed set", func(c *Contract) { c.Rules[0].Operator, c.Rules[0].Value = "in", nil }},
		{"wrong allowed type", func(c *Contract) {
			c.Rules[0] = Rule{ID: "allowed", Observation: "timeout", Operator: "in", Allowed: rawValues(`"bad-duration"`)}
		}},
	}
}

// Conflict detection is scoped to the declarations that apply to the same observations and modes.
func TestContractConflictsRespectScopesAndRuleTypes(t *testing.T) {
	for _, trial := range []struct {
		name        string
		first, next Rule
		conflict    bool
	}{
		{"profile", Rule{Operator: "activeProfile", Value: json.RawMessage(`"prod"`)}, Rule{Operator: "forbidProfile", Value: json.RawMessage(`"prod"`)}, true},
		{"same profile expectation", Rule{Operator: "activeProfile", Value: json.RawMessage(`"prod"`)}, Rule{Operator: "activeProfile", Value: json.RawMessage(`"prod"`)}, false},
		{"presence", Rule{Observation: "timeout", Operator: "present"}, Rule{Observation: "timeout", Operator: "absent"}, true},
		{"source", Rule{Observation: "timeout", Operator: "sourceIn", Allowed: rawValues(`"packaged"`)},
			Rule{Observation: "timeout", Operator: "sourceIn", Allowed: rawValues(`"externalFile"`)}, true},
		{"range", Rule{Observation: "timeout", Operator: "max", Value: json.RawMessage(`"1s"`)},
			Rule{Observation: "timeout", Operator: "min", Value: json.RawMessage(`"2s"`)}, true},
		{"incompatible sets", Rule{Observation: "timeout", Operator: "in", Allowed: rawValues(`"1s"`, `"2s"`)},
			Rule{Observation: "timeout", Operator: "in", Allowed: rawValues(`"3s"`)}, true},
		{"overlapping sets", Rule{Observation: "timeout", Operator: "in", Allowed: rawValues(`"1s"`, `"2s"`)},
			Rule{Observation: "timeout", Operator: "eq", Value: json.RawMessage(`"1000ms"`)}, false},
		{"presence and values", Rule{Observation: "timeout", Operator: "eq", Value: json.RawMessage(`"1s"`)},
			Rule{Observation: "timeout", Operator: "present"}, false},
		{"instance scope", Rule{Observation: "timeout", Operator: "present", Instance: "one"},
			Rule{Observation: "timeout", Operator: "absent", Instance: "two"}, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			contract := validationContract()
			first, next := trial.first, trial.next
			first.ID, next.ID = "first", "next"
			contract.Rules = []Rule{first, next}
			if err := ValidateContract(contract); (err != nil) != trial.conflict {
				t.Fatalf("unexpected conflict outcome: %v", err)
			}
		})
	}
}

// A snapshot must carry valid identity metadata and an observation payload appropriate to its state.
func TestSnapshotValidationRejectsInvalidMetadataAndPayloads(t *testing.T) {
	for _, trial := range []struct {
		name string
		edit func(*Snapshot)
	}{
		{"application identity", func(s *Snapshot) { s.Application = "" }},
		{"clock", func(s *Snapshot) { s.CapturedAt = "invalid" }},
		{"unconfirmed profiles", func(s *Snapshot) { s.ActiveProfiles = []string{"dev"} }},
		{"duplicate profiles", func(s *Snapshot) { s.ProfilesKnown, s.ActiveProfiles = true, []string{"dev", "dev"} }},
		{"bad observation state", func(s *Snapshot) { s.Observations[0].State = "unknown" }},
		{"duplicate observation", func(s *Snapshot) { s.Observations = append(s.Observations, s.Observations[0]) }},
		{"bad value", func(s *Snapshot) { s.Observations[0].Value = json.RawMessage(`"not-a-duration"`) }},
		{"private value", func(s *Snapshot) { s.Observations[0].State = "protected" }},
		{"raw origin", func(s *Snapshot) { s.Observations[0].Source = "/hidden/file" }},
		{"unknown provenance", func(s *Snapshot) { s.Observations[0].Provenance = "unknown" }},
		{"unconfirmed origin location", func(s *Snapshot) { s.Observations[0].Provenance = "partial" }},
		{"negative origin location", func(s *Snapshot) { s.Observations[0].Location.Line = 0 }},
		{"raw origin candidate", func(s *Snapshot) { s.Observations[0].Candidates = []string{"synthetic-private-path"} }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			snapshot := validationSnapshot()
			trial.edit(&snapshot)
			if err := ValidateSnapshot(snapshot); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	if err := ValidateSnapshot(validationSnapshot()); err != nil {
		t.Fatal(err)
	}
}

// validationContract creates a baseline against which individual negative mutations can be tested.
func validationContract() Contract {
	return Contract{Header: Document("contract"), Application: "routing", Environment: "lab", Mode: ConfigurationOnly,
		Observations: []ObservationSpec{{ID: "timeout", Kind: "binder", Type: "duration", Export: "value", Bindings: map[string]string{"*": "routing.timeout"}}},
		Rules:        []Rule{{ID: "timeout-rule", Observation: "timeout", Operator: "eq", Value: json.RawMessage(`"1s"`)}}}
}

// validationSnapshot supplies representative valid configuration evidence for boundary checks.
func validationSnapshot() Snapshot {
	return Snapshot{Header: Document("snapshot"), Application: "routing", Release: "v1", Environment: "lab",
		Instance: "primary", CapturePlan: "sha256:" + strings.Repeat("0", 64), CapturedAt: "2026-01-01T00:00:00Z",
		Observations: []Observation{{ID: "timeout", Kind: "binder", Type: "duration", State: "present", Value: json.RawMessage(`"1s"`),
			Source: "externalFile", Provenance: "available", Location: &OriginLocation{Line: 3, Column: 1}, Candidates: []string{"externalFile"}}}}
}

// rawValues produces literal JSON operands without coercing types through a generic value.
func rawValues(values ...string) []json.RawMessage {
	raw := make([]json.RawMessage, 0, len(values))
	for _, value := range values {
		raw = append(raw, json.RawMessage(value))
	}
	return raw
}
