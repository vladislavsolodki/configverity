package verify

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// Comparisons check scope and release identity before comparing equivalent typed representations.
func TestCompareChecksIdentityAndNormalizesTypedValues(t *testing.T) {
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.ConfigurationOnly,
		Observations: []protocol.ObservationSpec{
			{ID: "timeout", Kind: "binder", Type: "duration", Export: "value", Bindings: map[string]string{"*": "routing.timeout"}},
			{ID: "secret", Kind: "environment", Type: "string", Export: "presence", Bindings: map[string]string{"*": "routing.secret"}},
		}}
	makeSnapshot := func(release, timeout, state string) protocol.Snapshot {
		t.Helper()
		capture, err := protocol.MakeCapture(document, release)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := protocol.Digest(capture)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Environment: "lab",
			Instance: "one", Release: release, CapturePlan: digest, CapturedAt: "2026-12-02T00:00:00Z",
			Observations: []protocol.Observation{
				{ID: "timeout", Kind: "binder", Type: "duration", State: "present", Value: json.RawMessage(timeout)},
				{ID: "secret", Kind: "environment", Type: "string", State: state},
			}}
	}
	before := makeSnapshot("previous", `"1s"`, "protected")
	after := makeSnapshot("current", `"1000ms"`, "protected")
	if report, err := Compare(document, before, after); err != nil || report.Outcome != Pass {
		t.Fatalf("equivalent values differed: %#v %v", report, err)
	}
	changed := makeSnapshot("current", `"2s"`, "missing")
	if report, err := Compare(document, before, changed); err != nil || report.Outcome != Violation ||
		!slices.Equal(report.Checks, []protocol.Finding{Check("secret", Violation, "presence-changed"), Check("timeout", Violation, "value-changed")}) {
		t.Fatalf("unexpected change report: %#v %v", report, err)
	}
	for _, invalid := range []struct {
		name string
		edit func(*protocol.Snapshot)
	}{
		{"wrong application", func(s *protocol.Snapshot) { s.Application = "another" }},
		{"unmatched plan", func(s *protocol.Snapshot) { s.CapturePlan = before.CapturePlan }},
		{"unknown observation", func(s *protocol.Snapshot) { s.Observations[1].ID = "unknown" }},
		{"protected export", func(s *protocol.Snapshot) {
			s.Observations[1].State, s.Observations[1].Value = "present", json.RawMessage(`"synthetic-private-value"`)
		}},
		{"incompatible type", func(s *protocol.Snapshot) { s.Observations[0].Type = "string" }},
		{"invalid capture timestamp", func(s *protocol.Snapshot) { s.CapturedAt = "unknown" }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			altered := after
			altered.Observations = slices.Clone(after.Observations)
			invalid.edit(&altered)
			if _, err := Compare(document, before, altered); err == nil {
				t.Fatal("accepted incompatible candidate evidence")
			}
			if _, err := Compare(document, altered, before); err == nil {
				t.Fatal("accepted incompatible baseline evidence")
			}
		})
	}
}

// A rule applies only to its declared scope and reports missing operands as incomplete.
func TestPermanentRulesRespectScopeAndUnknownEvidence(t *testing.T) {
	document := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.ConfigurationOnly,
		Observations: []protocol.ObservationSpec{
			{ID: "actual", Kind: "binder", Type: "integer", Export: "value", Bindings: map[string]string{"*": "routing.actual"}},
			{ID: "limit", Kind: "binder", Type: "integer", Export: "value", Bindings: map[string]string{"*": "routing.limit"}},
			{ID: "replica", Kind: "binder", Type: "string", Export: "presence", Bindings: map[string]string{"*": "routing.replica"}},
		},
		Rules: []protocol.Rule{
			{ID: "allowed", Observation: "actual", Operator: "in", Allowed: []json.RawMessage{json.RawMessage(`"4"`), json.RawMessage(`"5"`)}},
			{ID: "min", Observation: "actual", Operator: "min", Value: json.RawMessage(`"3"`)},
			{ID: "bounded", Observation: "actual", Operator: "lessOrEqual", Other: "limit"},
			{ID: "profile", Operator: "activeProfile", Value: json.RawMessage(`"production"`)},
			{ID: "forbidden", Operator: "forbidProfile", Value: json.RawMessage(`"development"`)},
			{ID: "source", Observation: "actual", Operator: "sourceIn", Allowed: []json.RawMessage{json.RawMessage(`"externalFile"`)}},
			{ID: "present", Observation: "limit", Operator: "present"},
			{ID: "scoped", Observation: "replica", Operator: "absent", Instance: "another"},
		}}
	if err := protocol.ValidateContract(document); err != nil {
		t.Fatal(err)
	}
	plan, err := protocol.MakeCapture(document, "current")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(plan)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: "routing", Environment: "lab", Instance: "one",
		Release: "current", CapturePlan: digest, CapturedAt: "2026-12-02T00:00:00Z", Observations: []protocol.Observation{
			{ID: "actual", Kind: "binder", Type: "integer", State: "present", Value: json.RawMessage(`"5"`)},
		}}
	checks := func(snapshot protocol.Snapshot) map[string]string {
		t.Helper()
		report, err := Permanent(document, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		outcomes := make(map[string]string, len(report.Checks))
		for _, check := range report.Checks {
			outcomes[check.ID] = check.Outcome
		}
		return outcomes
	}
	without := checks(evidence)
	if without["scoped"] != "" || without["min"] != Pass || without["allowed"] != Pass {
		t.Fatalf("incorrect declared rule outcomes: %v", without)
	}
	for _, id := range []string{"bounded", "profile", "forbidden", "source", "present"} {
		if without[id] != Incomplete {
			t.Fatalf("missing evidence established an outcome for %s: %v", id, without)
		}
	}
	evidence.ProfilesKnown = true
	evidence.ActiveProfiles = []string{"production"}
	evidence.Observations[0].Source, evidence.Observations[0].Provenance = "externalFile", "available"
	evidence.Observations = append(evidence.Observations,
		protocol.Observation{ID: "limit", Kind: "binder", Type: "integer", State: "present", Value: json.RawMessage(`"6"`)})
	for id, outcome := range checks(evidence) {
		if outcome != Pass {
			t.Fatalf("complete valid evidence did not pass %s: %s", id, outcome)
		}
	}
}
