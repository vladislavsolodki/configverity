// Command schema generates the version 1 JSON schema from the protocol declarations.
package main

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"strings"

	"github.com/vladislavsolodki/configverity/internal/cli"
	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// schema represents a generated JSON Schema node before deterministic encoding.
type schema = map[string]any

// main writes the generated schema to stdout for reproducible comparison with the checked-in artifact.
func main() {
	definitions := map[string]schema{}
	var alternatives []schema
	for _, root := range []struct {
		kind  string
		model any
	}{
		{"contract", protocol.Contract{}}, {"capturePlan", protocol.CapturePlan{}},
		{"captureAuthorization", protocol.CaptureAuthorization{}}, {"snapshot", protocol.Snapshot{}},
		{"experimentPlan", protocol.Plan{}}, {"experimentResult", protocol.Result{}},
		{"behavioralResult", protocol.BehavioralResult{}}, {"trustedRunner", execution.Runner{}},
		{"comparisonReport", protocol.Findings{}}, {"verificationReport", protocol.Findings{}},
		{"compatibilityReport", verify.MatrixReport{}}, {"gatePolicy", verify.GatePolicy{}},
		{"releaseGateReport", protocol.Findings{}}, {"isolationRequest", isolation.Request{}},
		{"isolationReport", isolation.Report{}}, {"bundleManifest", isolation.Manifest{}},
		{"replayReport", isolation.ReplayReport{}}, {"diagnosisReport", cli.DiagnosisReport{}},
	} {
		object := objectSchema(reflect.TypeOf(root.model), definitions)
		properties := object["properties"].(map[string]schema)
		properties["schemaVersion"] = schema{"const": protocol.Version}
		properties["kind"] = schema{"const": root.kind}
		definitions[root.kind] = object
		alternatives = append(alternatives, schema{"$ref": "#/$defs/" + root.kind})
	}
	output := schema{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$id":     "https://vladislavsolodki.github.io/configverity/schemas/v1.json",
		"title":   "ConfigVerity version 1 protocol",
		"$defs":   definitions,
		"oneOf":   alternatives,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		os.Exit(1)
	}
}

// reference points to the shared definition for a protocol document or nested structure.
func reference(model reflect.Type, definitions map[string]schema) schema {
	if model == reflect.TypeFor[json.RawMessage]() {
		return schema{}
	}
	switch model.Kind() {
	case reflect.Pointer:
		return reference(model.Elem(), definitions)
	case reflect.Bool:
		return schema{"type": "boolean"}
	case reflect.Int:
		return schema{"type": "integer"}
	case reflect.String:
		return schema{"type": "string", "maxLength": protocol.StringMax}
	case reflect.Slice:
		return schema{"type": []string{"array", "null"}, "maxItems": protocol.CollectionMax,
			"items": reference(model.Elem(), definitions)}
	case reflect.Map:
		return schema{"type": []string{"object", "null"}, "maxProperties": protocol.CollectionMax,
			"additionalProperties": reference(model.Elem(), definitions)}
	case reflect.Struct:
		name := "type" + model.Name()
		if definitions[name] == nil {
			definitions[name] = objectSchema(model, definitions)
		}
		return schema{"$ref": "#/$defs/" + name}
	default:
		panic("unsupported schema type")
	}
}

// objectSchema translates model field names and presence constraints into a closed object definition.
func objectSchema(model reflect.Type, definitions map[string]schema) schema {
	fields := map[string]schema{}
	required := []string{}
	for field := range model.Fields() {
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Anonymous && name == "" {
			component := objectSchema(field.Type, definitions)
			maps.Copy(fields, component["properties"].(map[string]schema))
			required = append(required, component["required"].([]string)...)
			continue
		}
		if name == "" || name == "-" {
			continue
		}
		fields[name] = reference(field.Type, definitions)
		if name == "mode" {
			fields[name]["enum"] = []string{protocol.BehaviorOnly, protocol.ConfigurationOnly, protocol.Combined}
		}
		if options != "omitempty" && !protocol.OptionalAuthoredField(model, name) {
			required = append(required, name)
		}
	}
	return schema{"type": "object", "properties": fields, "required": required, "additionalProperties": false}
}
