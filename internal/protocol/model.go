// Package protocol defines the versioned documents and trust boundaries shared by
// ConfigVerity's collectors, runners, and offline verification commands.
package protocol

import "encoding/json"

// Version is the only supported document schema version.
const Version = 1

const (
	// BehaviorOnly requires a behavioral assertion and accepts no configuration requirements.
	BehaviorOnly = "behavior-only"
	// ConfigurationOnly requires configuration evidence and accepts no behavioral assertions.
	ConfigurationOnly = "configuration-only"
	// Combined requires both behavioral and configuration evidence.
	Combined = "combined"
)

// Header identifies a document's version and kind before semantic validation.
type Header struct {
	SchemaVersion int    `json:"schemaVersion"`
	Kind          string `json:"kind"`
}

// Document creates the current-version header for the given kind.
func Document(kind string) Header {
	return Header{SchemaVersion: Version, Kind: kind}
}

// Contract declares what evidence is required for one application and environment.
// A trusted runner and a release policy are authorized separately.
type Contract struct {
	Header
	Application  string            `json:"application"`
	Environment  string            `json:"environment"`
	Mode         string            `json:"mode"`
	Observations []ObservationSpec `json:"observations"`
	Rules        []Rule            `json:"rules"`
	Assertions   []AssertionSpec   `json:"assertions,omitempty"`
	Matrix       *MatrixSpec       `json:"matrix,omitempty"`
	Diagnosis    *DiagnosisSpec    `json:"diagnosis,omitempty"`
}

// DiagnosisSpec selects the matrix cell and baseline input to use for optional
// diagnosis, together with a named assertion or rule when explicitly supplied.
type DiagnosisSpec struct {
	Cell      string `json:"cell"`
	FromInput string `json:"fromInput"`
	Target    string `json:"target,omitempty"`
}

// ObservationSpec maps a stable logical ID to typed release-specific bindings and an export policy.
type ObservationSpec struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Type     string            `json:"type"`
	Export   string            `json:"export"`
	Required bool              `json:"required"`
	Bindings map[string]string `json:"bindings"`
}

// Rule declares a permanent configuration constraint with optional environment and instance scope.
type Rule struct {
	ID          string            `json:"id"`
	Observation string            `json:"observation,omitempty"`
	Operator    string            `json:"operator"`
	Other       string            `json:"other,omitempty"`
	Value       json.RawMessage   `json:"value,omitempty"`
	Allowed     []json.RawMessage `json:"allowed,omitempty"`
	Environment string            `json:"environment,omitempty"`
	Instance    string            `json:"instance,omitempty"`
}

// AssertionSpec identifies a behavioral check and the trusted evidence source that can satisfy it.
type AssertionSpec struct {
	ID       string            `json:"id"`
	Source   string            `json:"source"`
	Required bool              `json:"required"`
	Tests    map[string]string `json:"tests,omitempty"`
	Exit     *int              `json:"exit,omitempty"`
}

// CapturePlan is the release-specific projection sent to a collector. Authorization remains separate.
type CapturePlan struct {
	Header
	Application  string               `json:"application"`
	Release      string               `json:"release"`
	Observations []CaptureObservation `json:"observations"`
}

// CaptureObservation identifies the exact binding, type, and disclosure requested for one observation.
type CaptureObservation struct {
	ID      string `json:"id"`
	Binding string `json:"binding"`
	Kind    string `json:"kind"`
	Type    string `json:"type"`
	Export  string `json:"export"`
}

// Snapshot contains observed configuration for one instance and capture-plan digest at a declared time.
// Attempt association, where required, is stored in the experiment result.
type Snapshot struct {
	Header
	Application     string        `json:"application"`
	Release         string        `json:"release"`
	Environment     string        `json:"environment"`
	Instance        string        `json:"instance"`
	CapturePlan     string        `json:"capturePlan"`
	CapturedAt      string        `json:"capturedAt"`
	ActiveProfiles  []string      `json:"activeProfiles,omitempty"`
	DefaultProfiles []string      `json:"defaultProfiles,omitempty"`
	ProfilesKnown   bool          `json:"profilesKnown"`
	Observations    []Observation `json:"observations"`
}

// Observation records an explicit evidence state and, when authorized, a typed value and provenance.
type Observation struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Type       string          `json:"type"`
	State      string          `json:"state"`
	Value      json.RawMessage `json:"value,omitempty"`
	Source     string          `json:"source,omitempty"`
	Provenance string          `json:"provenance,omitempty"`
	Candidates []string        `json:"candidates,omitempty"`
	Location   *OriginLocation `json:"location,omitempty"`
}

// OriginLocation records one-based file coordinates without carrying a resource path.
type OriginLocation struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// MatrixSpec declares artifact and input combinations, their budget, and relationships to verify.
type MatrixSpec struct {
	Artifacts     []Artifact    `json:"artifacts"`
	Inputs        []InputSet    `json:"inputs"`
	Optional      []string      `json:"optional,omitempty"`
	Paths         []Path        `json:"paths,omitempty"`
	Sensitivities []Sensitivity `json:"sensitivities,omitempty"`
	Attribution   []Attribution `json:"attribution,omitempty"`
	Budget        Budget        `json:"budget"`
}

// Artifact identifies an application artifact and its release, optionally pinning the artifact digest.
type Artifact struct {
	ID      string `json:"id"`
	Release string `json:"release,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// InputSet declares logical environment and file references plus explicit variable removals.
// References are resolved by a separately trusted runner.
type InputSet struct {
	ID        string            `json:"id"`
	Variables map[string]string `json:"variables,omitempty"`
	Files     map[string]string `json:"files,omitempty"`
	Unset     []string          `json:"unset,omitempty"`
}

// Change groups atomic input actions and identifies prerequisite groups.
type Change struct {
	ID      string   `json:"id"`
	After   []string `json:"after,omitempty"`
	Actions []Action `json:"actions"`
}

// Action applies a single declared operation to a target, using a reference when required.
type Action struct {
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Reference string `json:"reference,omitempty"`
}

// Path lists matrix cells in the order of a declared deployment or rollback sequence.
type Path struct {
	ID    string   `json:"id"`
	Cells []string `json:"cells"`
}

// Sensitivity declares an expected evidence relationship between two cells.
type Sensitivity struct {
	ID          string          `json:"id"`
	Before      string          `json:"before"`
	After       string          `json:"after"`
	Observation string          `json:"observation,omitempty"`
	Assertion   string          `json:"assertion,omitempty"`
	Operator    string          `json:"operator"`
	Value       json.RawMessage `json:"value,omitempty"`
}

// Attribution names a controlled comparison across two artifact and two configuration variants.
type Attribution struct {
	ID                string `json:"id"`
	PreviousBaseline  string `json:"previousBaseline"`
	PreviousCandidate string `json:"previousCandidate"`
	CandidateBaseline string `json:"candidateBaseline"`
	CandidateChanged  string `json:"candidateChanged"`
}

// Budget bounds experiment count, repeat attempts, per-attempt time, and total time in milliseconds.
type Budget struct {
	MaxExperiments int `json:"maxExperiments"`
	Attempts       int `json:"attempts"`
	TimeoutMillis  int `json:"timeoutMillis"`
	TotalMillis    int `json:"totalMillis"`
}

// Plan records the deterministic matrix, capture digests, and verification-policy identity derived from a contract.
type Plan struct {
	Header
	Application   string        `json:"application"`
	Environment   string        `json:"environment"`
	Policy        string        `json:"policy"`
	Artifacts     []Artifact    `json:"artifacts"`
	Inputs        []InputSet    `json:"inputs"`
	Cells         []Cell        `json:"cells"`
	Paths         []Path        `json:"paths,omitempty"`
	Sensitivities []Sensitivity `json:"sensitivities,omitempty"`
	Attribution   []Attribution `json:"attribution,omitempty"`
	Budget        Budget        `json:"budget"`
}

// Cell pairs an artifact with an input and records whether the plan requires that evidence.
type Cell struct {
	ID       string `json:"id"`
	Artifact string `json:"artifact"`
	Input    string `json:"input"`
	Capture  string `json:"capture,omitempty"`
	Required bool   `json:"required"`
}

// BehavioralResult is structured output from a trusted test adapter for the named experiment and attempt.
type BehavioralResult struct {
	Header
	Experiment string      `json:"experiment"`
	Attempt    string      `json:"attempt"`
	Startup    string      `json:"startup,omitempty"`
	Assertions []Assertion `json:"assertions"`
}

// Assertion records one selected behavior outcome without the raw test transcript.
type Assertion struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
}

// Result records one execution attempt bound to the plan, cell, artifact, input, and runner context.
// SnapshotAssociation links the snapshot to this attempt under the trusted-adapter boundary.
type Result struct {
	Header
	Plan                string      `json:"plan"`
	Cell                string      `json:"cell"`
	Artifact            string      `json:"artifact"`
	Input               string      `json:"input"`
	Attempt             string      `json:"attempt"`
	Context             string      `json:"context"`
	RecordedAt          string      `json:"recordedAt"`
	Status              string      `json:"status"`
	Assertions          []Assertion `json:"assertions,omitempty"`
	Snapshot            *Snapshot   `json:"snapshot,omitempty"`
	SnapshotAssociation string      `json:"snapshotAssociation,omitempty"`
}

// Findings combines individual checks into a report that preserves the mode and aggregate outcome.
type Findings struct {
	Header
	Outcome string    `json:"outcome"`
	Mode    string    `json:"mode,omitempty"`
	Checks  []Finding `json:"checks"`
}

// Finding is a stable check identifier, outcome, and optional reason suitable for machine-readable reports.
type Finding struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}
