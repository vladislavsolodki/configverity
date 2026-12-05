package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capture decoding rejects unknown fields, duplicates and incompatible versions before typed use.
func TestStrictCaptureDocuments(t *testing.T) {
	valid := `{"schemaVersion":1,"kind":"capturePlan","application":"routing","release":"current","observations":[]}`
	invalid := []string{
		strings.Replace(valid, `"release"`, `"Release"`, 1),
		strings.Replace(valid, `"release":"current"`, `"release":"current","release":"previous"`, 1),
		strings.Replace(valid, "current", `\uD800`, 1),
		strings.Replace(valid, "current", `\uDC00`, 1),
		strings.Replace(valid, `"schemaVersion":1`, `"schemaVersion":2`, 1),
		valid + " null",
	}
	if _, err := Decode[CapturePlan]([]byte(valid), "capturePlan"); err != nil {
		t.Fatal(err)
	}
	for _, input := range invalid {
		if _, err := Decode[CapturePlan]([]byte(input), "capturePlan"); err == nil {
			t.Errorf("accepted invalid document %q", input)
		}
	}
}

// Supported unit and number spellings compare as exact values without floating-point rounding.
func TestExactNormalization(t *testing.T) {
	for _, tc := range []struct{ kind, left, right string }{
		{"duration", `"1000ms"`, `"1s"`},
		{"duration", `"0.000000001s"`, `"1ns"`},
		{"dataSize", `"2KiB"`, `"2048B"`},
		{"decimal", `"9007199254740993.000"`, `"9007199254740993"`},
		{"list:duration", `["1s","10ms"]`, `["1000ms","0.01s"]`},
	} {
		a, leftErr := Normalize(tc.kind, json.RawMessage(tc.left))
		b, rightErr := Normalize(tc.kind, json.RawMessage(tc.right))
		if leftErr != nil || rightErr != nil || !Equal(a, b) {
			t.Errorf("%s normalization mismatch: %v %v", tc.kind, leftErr, rightErr)
		}
	}
	if _, err := Normalize("duration", json.RawMessage(`"0.1ns"`)); err == nil {
		t.Fatal("accepted subnanosecond duration")
	}
}

// A second writer must leave the original evidence file intact.
func TestExclusiveDocumentPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := Write(path, map[string]string{"value": "first"}); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, map[string]string{"value": "second"}); err == nil {
		t.Fatal("replaced existing document")
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "first") {
		t.Fatalf("previous publication changed: %v", err)
	}
}

// The checked-in capture vector must hash identically in Go and Java to bind snapshots to the same plan.
func TestSharedCaptureDigest(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vectors", "capture-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Document CapturePlan `json:"document"`
		Digest   string      `json:"digest"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	value, err := Digest(vector.Document)
	if err != nil || value != vector.Digest {
		t.Fatalf("shared capture digest mismatch: %v %v", value, err)
	}
}

// YAML aliases, merged fields and ambiguous scalars must not bypass strict JSON validation.
func TestYAMLAuthoringRejectsAmbiguousDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contract.yaml")
	valid := "schemaVersion: 1\nkind: contract\nmode: configuration-only\napplication: checkout\nenvironment: test\nobservations: []\nrules: []\n"
	for _, trial := range []struct {
		content string
		valid   bool
	}{
		{valid, true},
		{strings.Replace(valid, "mode: configuration-only\n", "", 1), false},
		{valid + "mode: behavior-only\n", false},
		{valid + "application: second\n", false},
		{valid + "---\napplication: second\n", false},
		{strings.Replace(valid, "observations: []", "observations: &ref []", 1), false},
		{strings.Replace(valid, "observations: []", "observations: !custom []", 1), false},
		{strings.Replace(valid, "application: checkout", "application: null", 1), false},
		{strings.Replace(valid, "schemaVersion: 1", "schemaVersion: 0x1", 1), false},
		{strings.Replace(valid, "kind: contract", "Kind: contract", 1), false},
	} {
		if err := os.WriteFile(path, []byte(trial.content), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load[Contract](path, "contract")
		if (err == nil) != trial.valid {
			t.Errorf("unexpected YAML outcome: %v", err)
		}
	}
}

// Conflicting value rules fail validation while separate provenance constraints retain their own scope.
func TestContradictoryValueRulesAndIndependentProvenance(t *testing.T) {
	contract := Contract{
		Header: Document("contract"), Application: "routing", Environment: "lab", Mode: ConfigurationOnly,
		Observations: []ObservationSpec{{ID: "timeout", Kind: "binder", Type: "duration", Export: "value",
			Bindings: map[string]string{"*": "routing.timeout"}}},
	}
	contract.Rules = []Rule{
		{ID: "range", Observation: "timeout", Operator: "min", Value: json.RawMessage(`"2s"`)},
		{ID: "value", Observation: "timeout", Operator: "eq", Value: json.RawMessage(`"1s"`)},
	}
	if err := ValidateContract(contract); err == nil {
		t.Fatal("accepted contradictory limits")
	}
	contract.Rules[1].Value = json.RawMessage(`"2000ms"`)
	contract.Rules = append(contract.Rules, Rule{ID: "origin", Observation: "timeout", Operator: "sourceIn",
		Allowed: []json.RawMessage{json.RawMessage(`"applicationDefault"`)}})
	if err := ValidateContract(contract); err != nil {
		t.Fatalf("rejected compatible value and provenance constraints: %v", err)
	}
}

// FuzzStrictJSON exercises the bounded parser and canonical representation on arbitrary byte input.
func FuzzStrictJSON(f *testing.F) {
	for _, seed := range []string{`{"x":1}`, `{"x":"\uD800"}`, `{"x":1,"x":2}`, `"🐶"`, `[[[]]]`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		result, err := Parse([]byte(data))
		if err != nil {
			return
		}
		encoded, err := json.Marshal(result)
		if err != nil || !json.Valid(encoded) {
			t.Fatalf("accepted value cannot be encoded: %v", err)
		}
	})
}
