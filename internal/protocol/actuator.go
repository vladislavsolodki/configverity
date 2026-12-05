package protocol

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// CaptureAuthorization is the independently trusted approval for selected bindings,
// profile names, and value exports for one release and instance.
type CaptureAuthorization struct {
	Header
	Application  string               `json:"application"`
	Release      string               `json:"release"`
	Environment  string               `json:"environment"`
	Instance     string               `json:"instance"`
	Observations []CaptureObservation `json:"observations"`
	Profiles     []string             `json:"profiles"`
}

// ImportActuator projects approved observations from a supplied offline Actuator response.
// The caller supplies the capture time and is responsible for authenticating the response.
func ImportActuator(plan CapturePlan, authorization CaptureAuthorization, endpoint string, data []byte, at time.Time) (Snapshot, error) {
	if plan.Application != authorization.Application || plan.Release != authorization.Release ||
		!ID(authorization.Environment) || !ID(authorization.Instance) ||
		(endpoint != "env" && endpoint != "configprops") {
		return Snapshot{}, errors.New("invalid or incompatible import authorization")
	}
	if err := ValidateCapture(plan); err != nil {
		return Snapshot{}, err
	}
	grants := CapturePlan{Application: authorization.Application, Release: authorization.Release, Observations: authorization.Observations}
	if err := ValidateCapture(grants); err != nil {
		return Snapshot{}, err
	}
	parsed, err := Parse(data)
	if err != nil {
		return Snapshot{}, err
	}
	document, ok := parsed.(map[string]any)
	collection := map[string]string{"env": "propertySources", "configprops": "contexts"}
	if !ok || document[collection[endpoint]] == nil {
		return Snapshot{}, errors.New("unsupported Actuator response")
	}
	digest, err := Digest(plan)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{Header: Document("snapshot"), Application: plan.Application, Release: plan.Release,
		Environment: authorization.Environment, Instance: authorization.Instance, CapturedAt: at.UTC().Format(time.RFC3339Nano),
		CapturePlan: digest, Observations: []Observation{}}
	if endpoint == "env" {
		snapshot.ActiveProfiles, snapshot.DefaultProfiles, snapshot.ProfilesKnown = importProfiles(document, authorization.Profiles)
	}
	for _, spec := range plan.Observations {
		observation := Observation{ID: spec.ID, Type: spec.Type, Kind: spec.Kind, State: "unavailable", Provenance: "unavailable"}
		index := slices.IndexFunc(authorization.Observations, func(grant CaptureObservation) bool {
			return grant.ID == spec.ID && grant.Kind == spec.Kind && grant.Type == spec.Type && grant.Binding == spec.Binding
		})
		if index >= 0 {
			export := spec.Export == "value" && authorization.Observations[index].Export == "value"
			observation = importValue(observation, spec, endpoint, document, export)
		}
		snapshot.Observations = append(snapshot.Observations, observation)
	}
	return snapshot, ValidateSnapshot(snapshot)
}

// importProfiles discloses names only when the response's profile set fits the separate allowlist.
func importProfiles(document map[string]any, allowed []string) (active, defaults []string, known bool) {
	profiles := make([][]string, 0, 2)
	for _, field := range []string{"activeProfiles", "defaultProfiles"} {
		raw, ok := document[field].([]any)
		if !ok {
			return nil, nil, false
		}
		var selected []string
		for _, item := range raw {
			name, ok := item.(string)
			if !ok || !ID(name) || !slices.Contains(allowed, name) || slices.Contains(selected, name) {
				return nil, nil, false
			}
			selected = append(selected, name)
		}
		profiles = append(profiles, selected)
	}
	return profiles[0], profiles[1], true
}

// importValue projects one approved endpoint binding and preserves unavailable, invalid and protected states.
func importValue(observation Observation, spec CaptureObservation, endpoint string, document map[string]any, export bool) Observation {
	var value any
	var available bool
	switch {
	case endpoint == "env" && spec.Kind == "environment":
		value, available = envProperty(document, spec.Binding)
	case endpoint == "configprops" && spec.Kind == "configurationObject":
		value, available = beanProperty(document, spec.Binding)
	default:
		return observation
	}
	if !available {
		return observation
	}
	observation.Source, observation.Provenance = "imported", "partial"
	switch {
	case value == nil:
		observation.State = "null"
	case !export || masked(value):
		observation.State = "protected"
	default:
		raw, err := json.Marshal(actuatorValue(spec.Type, value))
		if _, typeErr := Normalize(spec.Type, raw); err != nil || typeErr != nil {
			observation.State = "invalid"
		} else {
			observation.State, observation.Value = "present", raw
		}
	}
	return observation
}

// masked detects sanitization markers before an imported value can be treated as application evidence.
func masked(value any) bool {
	switch typed := value.(type) {
	case string:
		return typed == "******" || strings.Contains(typed, "${")
	case []any:
		return slices.ContainsFunc(typed, masked)
	default:
		return false
	}
}

// actuatorValue converts the endpoint representation to the selected wire representation for typed validation.
func actuatorValue(kind string, value any) any {
	if list, ok := value.([]any); ok && strings.HasPrefix(kind, "list:") {
		result := make([]any, len(list))
		for i, item := range list {
			result[i] = actuatorValue(strings.TrimPrefix(kind, "list:"), item)
		}
		return result
	}
	if number, ok := value.(json.Number); ok && (kind == "integer" || kind == "decimal") {
		return number.String()
	}
	return value
}

// envProperty reads the requested property from the supported Environment response shape.
func envProperty(document map[string]any, binding string) (any, bool) {
	for _, candidate := range array(document["propertySources"]) {
		source := object(candidate)
		if item := object(object(source["properties"])[binding]); item != nil {
			value, found := item["value"]
			return value, found
		}
	}
	return nil, false
}

// beanProperty locates the selected configuration-properties observation without choosing an ambiguous match.
func beanProperty(document map[string]any, binding string) (any, bool) {
	var result any
	matches := 0
	for _, rawContext := range object(document["contexts"]) {
		for _, rawBean := range object(object(rawContext)["beans"]) {
			node, found := beanValue(object(rawBean), binding)
			if found {
				result, matches = node, matches+1
			}
		}
	}
	return result, matches == 1
}

// beanValue resolves the selected binding within one exported configuration-properties bean.
func beanValue(bean map[string]any, binding string) (any, bool) {
	prefix, isString := bean["prefix"].(string)
	if !isString {
		return nil, false
	}
	path, matchesPrefix := strings.CutPrefix(binding, prefix+".")
	if !matchesPrefix {
		return nil, false
	}
	node := bean["properties"]
	for _, segment := range strings.Split(path, ".") {
		next, found := object(node)[segment]
		if !found {
			return nil, false
		}
		node = next
	}
	return node, true
}

// object yields a nil map for incompatible response nodes so missing evidence remains explicit.
func object(value any) map[string]any {
	result, _ := value.(map[string]any)
	return result
}

// array reads a response sequence without accepting an object or scalar in its place.
func array(value any) []any {
	result, _ := value.([]any)
	return result
}
