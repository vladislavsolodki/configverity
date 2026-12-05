package protocol

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// Imported configprops requires the selected type and grant and refuses competing matches.
func TestActuatorConfigPropertiesRespectTypeGrantsAndAmbiguity(t *testing.T) {
	tests := []struct{ id, key, kind, valueType, state, value string }{
		{"ports", "routing.ports", "configurationObject", "list:integer", "present", `["1","2"]`},
		{"fraction", "routing.fraction", "configurationObject", "decimal", "present", `"1.25"`},
		{"name", "routing.nested.name", "configurationObject", "string", "present", `"route"`},
		{"masked", "routing.masked", "configurationObject", "list:string", "protected", ""},
		{"missing", "routing.nested.missing", "configurationObject", "string", "unavailable", ""},
		{"other", "other.key", "configurationObject", "string", "unavailable", ""},
		{"duplicated", "routing.duplicated", "configurationObject", "string", "unavailable", ""},
		{"wrong-kind", "routing.ports", "environment", "list:integer", "unavailable", ""},
		{"null", "routing.nullable", "configurationObject", "integer", "null", ""},
		{"invalid", "routing.invalid", "configurationObject", "duration", "invalid", ""},
	}
	var specs []CaptureObservation
	for _, trial := range tests {
		specs = append(specs, CaptureObservation{ID: trial.id, Binding: trial.key, Kind: trial.kind, Type: trial.valueType, Export: "value"})
	}
	plan, grants := importFixture(specs)
	data := []byte(`{"contexts":{"main":{"beans":{"routing":{"prefix":"routing","properties":{
		"ports":[1,2],"fraction":1.25,"nested":{"name":"route"},"masked":["one","******"],
		"duplicated":"first","nullable":null,"invalid":"nonsense"}},"malformed":{"prefix":true}}},
		"child":{"beans":{"routing":{"prefix":"routing","properties":{"duplicated":"second"}}}}}}`)
	snapshot, err := ImportActuator(plan, grants, "configprops", data, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	for i, trial := range tests {
		got := snapshot.Observations[i]
		if got.ID != trial.id || got.State != trial.state || string(got.Value) != trial.value {
			t.Errorf("%s: got state=%s value=%s", trial.id, got.State, got.Value)
		}
	}
}

// Environment imports reveal only approved bindings and profile names.
func TestActuatorEnvironmentHonorsExactGrantAndAllowedProfiles(t *testing.T) {
	specs := []CaptureObservation{
		{ID: "selected", Kind: "environment", Binding: "route.name", Type: "string", Export: "value"},
		{ID: "missing", Kind: "environment", Binding: "route.missing", Type: "string", Export: "value"},
		{ID: "mismatched", Kind: "environment", Binding: "route.name", Type: "string", Export: "value"},
		{ID: "withheld", Kind: "environment", Binding: "route.name", Type: "string", Export: "value"},
	}
	plan, grants := importFixture(specs)
	grants.Observations[2].Binding = "route.other"
	grants.Observations[3].Export = "protected"
	data := []byte(`{"activeProfiles":["staging"],"defaultProfiles":["default"],"propertySources":[
		{"name":"synthetic-private-path","properties":{"route.name":{"value":"primary"}}},
		{"name":"second","properties":{"route.name":{"value":"secondary"}}}]}`)
	got, err := ImportActuator(plan, grants, "env", data, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !got.ProfilesKnown || !reflect.DeepEqual(got.ActiveProfiles, []string{"staging"}) ||
		string(got.Observations[0].Value) != `"primary"` || got.Observations[1].State != "unavailable" ||
		got.Observations[2].State != "unavailable" || got.Observations[3].State != "protected" {
		t.Fatalf("unexpected environment import: %#v", got)
	}
	for _, profiles := range []any{nil, []any{true}, []any{"unknown"}, []any{"staging", "staging"}} {
		badProfiles, err := json.Marshal(map[string]any{"activeProfiles": profiles, "defaultProfiles": []string{"default"}, "propertySources": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := ImportActuator(plan, grants, "env", badProfiles, time.Unix(1, 0))
		if err != nil || snapshot.ProfilesKnown || len(snapshot.ActiveProfiles) != 0 {
			t.Fatalf("invalid profile evidence was imported: %#v, %v", snapshot, err)
		}
	}
}

// Malformed authorizations and endpoint inputs cannot yield accepted snapshots.
func TestActuatorRejectsMalformedRequests(t *testing.T) {
	for _, name := range []string{"identity", "plan", "authorization", "malformed", "shape", "endpoint"} {
		t.Run(name, func(t *testing.T) {
			plan, grants := importFixture(nil)
			endpoint, data := "env", `{"propertySources":[]}`
			switch name {
			case "identity":
				grants.Application = "another"
			case "plan":
				plan.Observations = []CaptureObservation{{ID: "invalid"}}
			case "authorization":
				grants.Observations = []CaptureObservation{{ID: "invalid"}}
			case "malformed":
				data = "{"
			case "shape":
				data = "{}"
			case "endpoint":
				endpoint = "anything"
			}
			if _, err := ImportActuator(plan, grants, endpoint, []byte(data), time.Unix(1, 0)); err == nil {
				t.Fatal("invalid import accepted")
			}
		})
	}
}

// importFixture pairs a selection with independent authorization for the importer under test.
func importFixture(specs []CaptureObservation) (CapturePlan, CaptureAuthorization) {
	plan := CapturePlan{Header: Document("capturePlan"), Application: "routing", Release: "v1", Observations: specs}
	grants := CaptureAuthorization{Application: plan.Application, Release: plan.Release, Environment: "lab",
		Instance: "primary", Observations: append([]CaptureObservation(nil), specs...), Profiles: []string{"default", "staging"}}
	return plan, grants
}
