package protocol

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Malformed and oversized documents fail before typed evidence decoding,
// including inputs that a permissive JSON decoder might accept.
func TestJSONRejectsMalformedAndOverLimitEvidence(t *testing.T) {
	var object strings.Builder
	object.WriteByte('{')
	for i := 0; i <= CollectionMax; i++ {
		fmt.Fprintf(&object, `"key%d":0,`, i)
	}
	largeObject := strings.TrimSuffix(object.String(), ",") + "}"
	tests := []string{
		"{", `{"a":}`, `{"a":1`, `{"a"`, "[", "[1,]", "null true",
		`{"value":"\uXX00"}`, `{"value":"\uD800\u0000"}`, `{"value":"\uD800\uZZZZ"}`,
		strings.Repeat("[", DepthLimit+2) + "null" + strings.Repeat("]", DepthLimit+2),
		`"` + strings.Repeat("x", StringMax+1) + `"`,
		"[" + strings.Repeat("0,", CollectionMax) + "0]", largeObject,
		`{"` + strings.Repeat("x", StringMax+1) + `":0}`,
	}
	for i, input := range tests {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted malformed evidence at case %d", i)
		}
	}
	got, err := Parse([]byte(`"valid \uD83D\uDE00"`))
	if err != nil || got != "valid 😀" {
		t.Fatalf("surrogate pair: %v, %v", got, err)
	}
}

// Equivalent strings canonicalize to the same digest, while unsupported number forms cannot enter it.
func TestProtocolDigestCanonicalizesEscapesAndRejectsUnsupportedNumbers(t *testing.T) {
	left := json.RawMessage(`{ "z": ["/","\t","\u0001"], "a": "\"\\\b\f\n\r" }`)
	right := json.RawMessage(`{"a":"\"\\\b\f\n\r","z":["\/","\u0009","\u0001"]}`)
	a, firstErr := Digest(left)
	b, secondErr := Digest(right)
	if firstErr != nil || secondErr != nil || a != b {
		t.Fatalf("canonical identities differ: %q, %q, %v, %v", a, b, firstErr, secondErr)
	}
	for _, invalid := range []any{map[string]int64{"unsafe": 1 << 53}, []float64{1.25}, make(chan bool), strings.Repeat("x", StringMax+1)} {
		if _, err := Digest(invalid); err == nil {
			t.Errorf("unsupported digest input accepted: %T", invalid)
		}
	}
}

// The supported authoring subset preserves boolean types and list ordering when projected to JSON.
func TestYAMLAuthoringPreservesBooleanValuesAndSelectionLists(t *testing.T) {
	source := `schemaVersion: 1
kind: contract
mode: configuration-only
application: routing
environment: lab
observations:
  - id: enabled
    kind: binder
    type: boolean
    export: value
    required: false
    bindings: {"*": routing.enabled}
rules:
  - id: active
    observation: enabled
    operator: in
    allowed: [true, false]
`
	path := filepath.Join(t.TempDir(), "contract.yaml")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	contract, err := Load[Contract](path, "contract")
	if err != nil || ValidateContract(contract) != nil || string(contract.Rules[0].Allowed[0]) != "true" || contract.Observations[0].Required {
		t.Fatalf("unexpected YAML declaration: %#v %v", contract, err)
	}
	for _, replacement := range []string{"[!!binary aGk=]", "[!unknown abc]", "[*unknown]"} {
		if err := os.WriteFile(path, []byte(strings.Replace(source, "[true, false]", replacement, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load[Contract](path, "contract"); err == nil {
			t.Errorf("accepted unsupported YAML selection: %q", replacement)
		}
	}
}

// Evidence must use the declared representation before normalization can compare it.
func TestTypedEvidenceRejectsIncompatibleRepresentations(t *testing.T) {
	for _, trial := range []struct{ kind, input string }{
		{"boolean", `"true"`}, {"integer", "1"}, {"integer", `"1e1"`},
		{"list:string", `"one"`}, {"list:duration", `["1s",false]`},
		{"dataSize", `"3kittens"`}, {"duration", `"3fortnights"`},
		{"unknown", `"x"`}, {"string", `"\uD800"`},
	} {
		if _, err := Normalize(trial.kind, json.RawMessage(trial.input)); err == nil {
			t.Errorf("accepted %s as %s", trial.input, trial.kind)
		}
	}
	known, err := Normalize("presence", json.RawMessage(`"present"`))
	if err != nil || known != "present" || ValueType("unknown") {
		t.Fatalf("unexpected presence or type result: %v %v", known, err)
	}
	x, err := Normalize("integer", json.RawMessage(`"9007199254740993"`))
	if err != nil || Equal(x, "9007199254740993") || Equal(true, false) || Equal([]any{"one"}, []any{"two"}) {
		t.Fatalf("unexpected typed equality: %v %v", x, err)
	}
	if _, supported := Order(x, "1"); supported {
		t.Fatal("ordered incomparable values")
	}
}
