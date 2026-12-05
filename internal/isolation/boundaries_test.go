package isolation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// isolationFixture builds compatible declarations so individual boundary tests can vary one input at a time.
func isolationFixture() (protocol.Contract, Request) {
	contract := protocol.Contract{Header: protocol.Document("contract"), Application: "routing", Environment: "lab", Mode: protocol.BehaviorOnly,
		Assertions: []protocol.AssertionSpec{{ID: "target", Source: "structured", Required: true}}}
	request := Request{Header: protocol.Document("isolationRequest"), Artifact: protocol.Artifact{ID: "app", Release: "current"},
		Baseline: protocol.InputSet{ID: "baseline", Variables: map[string]string{"ROUTE": "old", "REMOVE": "old"},
			Files: map[string]string{"base": "original"}, Unset: []string{"EXTRA"}},
		Changes: []protocol.Change{
			{ID: "switch", Actions: []protocol.Action{{Operation: "envChange", Target: "ROUTE", Reference: "new"},
				{Operation: "envRemove", Target: "REMOVE"}, {Operation: "fileReplace", Target: "base", Reference: "alternate"}}},
			{ID: "extra", After: []string{"switch"}, Actions: []protocol.Action{{Operation: "envAdd", Target: "EXTRA", Reference: "new"},
				{Operation: "fileAdd", Target: "overlay", Reference: "prepared"}}},
		},
		Target: "target", Category: "assertion",
		Budget: protocol.Budget{MaxExperiments: 8, Attempts: 1, TimeoutMillis: 100, TotalMillis: 1000}}
	return contract, request
}

// Each subset starts from the original baseline and applies all actions in the selected groups.
func TestDeclaredChangesMaterializeAtomicallyFromCleanBaseline(t *testing.T) {
	contract, request := isolationFixture()
	if err := Validate(contract, request); err != nil {
		t.Fatal(err)
	}
	all, err := Materialize(request, []string{"extra", "switch"})
	expected := protocol.InputSet{ID: "baseline", Variables: map[string]string{"ROUTE": "new", "EXTRA": "new"},
		Files: map[string]string{"base": "alternate", "overlay": "prepared"}, Unset: []string{"REMOVE"}}
	if err != nil || !reflect.DeepEqual(all, expected) {
		t.Fatalf("unexpected materialization: %#v %v", all, err)
	}
	if _, err := Materialize(request, []string{"extra"}); err == nil {
		t.Fatal("materialized a group without its dependency")
	}
	clean, err := Materialize(request, nil)
	if err != nil || !reflect.DeepEqual(clean, request.Baseline) || clean.Variables["ROUTE"] != "old" {
		t.Fatalf("baseline changed: %#v %v", clean, err)
	}
}

// Bad group dependencies and target declarations fail before the experiment budget can be used.
func TestInvalidIsolationDeclarations(t *testing.T) {
	for _, trial := range []struct {
		name string
		edit func(*Request)
	}{
		{"artifact", func(r *Request) { r.Artifact.Digest = "sha256:invalid" }},
		{"baseline", func(r *Request) { r.Baseline.ID = "" }},
		{"budget", func(r *Request) { r.Budget.MaxExperiments = 1 }},
		{"unknown assertion", func(r *Request) { r.Target = "unknown" }},
		{"unknown rule", func(r *Request) { r.Category = "rule" }},
		{"category", func(r *Request) { r.Category = "unknown" }},
		{"duplicate", func(r *Request) { r.Changes[1].ID = r.Changes[0].ID }},
		{"forward dependency", func(r *Request) { r.Changes[0].After = []string{"extra"} }},
		{"overlap", func(r *Request) { r.Changes[1].Actions[0].Target = "ROUTE" }},
		{"reserved environment", func(r *Request) { r.Changes[1].Actions[0].Target = "CONFIGVERITY_RESULT" }},
		{"removal with reference", func(r *Request) { r.Changes[0].Actions[1].Reference = "old" }},
		{"missing replacement", func(r *Request) { r.Changes[0].Actions[2].Target = "unknown" }},
		{"unknown operation", func(r *Request) { r.Changes[0].Actions[0].Operation = "delete" }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			contract, request := isolationFixture()
			trial.edit(&request)
			if err := Validate(contract, request); err == nil {
				t.Fatal("accepted invalid isolation declaration")
			}
		})
	}
}

// Inadmissible removals may be skipped. An unknown admissible removal or an
// exhausted budget leaves a reproducer without a verified minimality claim.
func TestIsolationRequiresCompletedAdmissibleRemovalChecks(t *testing.T) {
	for _, trial := range []struct {
		name     string
		limit    int
		outcomes map[string]string
		want     string
		retained []string
	}{
		{"dependent pair", 8, map[string]string{"a": "not_reproduced", "b": "inadmissible"}, "verified_1_minimal", []string{"a", "b"}},
		{"unknown removal", 8, map[string]string{"a": "inconclusive", "b": "not_reproduced"}, "confirmed_original", []string{"a", "b"}},
		{"baseline proves singleton minimality", 3, map[string]string{"a": "reproduced"}, "verified_1_minimal", []string{"a"}},
		{"budget exhausted", 2, nil, "confirmed_original", []string{"a", "b"}},
	} {
		t.Run(trial.name, func(t *testing.T) {
			session := probeSession{ctx: context.Background(), limit: trial.limit, memo: map[string]string{},
				run: func(groups []string) string {
					switch strings.Join(groups, ",") {
					case "":
						return "not_reproduced"
					case "a,b":
						return "reproduced"
					default:
						return trial.outcomes[strings.Join(groups, ",")]
					}
				}}
			report := isolationReport(Report{Outcome: "inconclusive"}, []string{"a", "b"}, &session)
			if report.Outcome != trial.want || !slices.Equal(report.Retained, trial.retained) || len(report.Probes) > trial.limit {
				t.Fatalf("unexpected isolation report: %#v", report)
			}
		})
	}
}

// A smaller confirmed set can remain unproved minimal, while infrastructure failures have their own outcome.
func TestIsolationDistinguishesReducedUnprovenAndInfrastructureOutcomes(t *testing.T) {
	session := probeSession{ctx: context.Background(), limit: 3, memo: map[string]string{},
		run: func(groups []string) string {
			if len(groups) == 0 {
				return "not_reproduced"
			}
			return "reproduced"
		}}
	report := isolationReport(Report{Outcome: "inconclusive"}, []string{"a", "b", "c"}, &session)
	if report.Outcome != "confirmed_reduced" || !slices.Equal(report.Retained, []string{"a", "b"}) {
		t.Fatalf("unexpected reduced evidence: %#v", report)
	}
	for _, trial := range []struct {
		probe string
		want  string
	}{{"inconclusive", "inconclusive"}, {"execution_error", "execution_error"}, {"reproduced", "inconclusive"}} {
		session := probeSession{ctx: context.Background(), limit: 3, memo: map[string]string{},
			run: func(groups []string) string {
				if len(groups) == 0 {
					return trial.probe
				}
				return "reproduced"
			}}
		report := isolationReport(Report{Outcome: "inconclusive"}, []string{"a", "b"}, &session)
		if report.Outcome != trial.want || len(report.Retained) != 0 {
			t.Fatalf("baseline %s produced incorrect isolation evidence: %#v", trial.probe, report)
		}
	}
}

// The oracle covers 32,768 cases across two dependency models, including
// non-monotonic predicates. It checks every admissible one-group removal of
// the returned set. The probe is synthetic and does not launch a process.
func TestIsolationMatchesExhaustiveReferenceForFourGroups(t *testing.T) {
	groups := []string{"a", "b", "c", "d"}
	full := 1<<len(groups) - 1
	for _, dependency := range []bool{false, true} {
		admissible := func(subset int) bool { return !dependency || subset&2 == 0 || subset&1 != 0 }
		for predicate := 1 << full; predicate < 1<<(full+1); predicate += 2 {
			checkIsolationOracle(t, groups, predicate, admissible)
		}
	}
}

// checkIsolationOracle checks reproduction and every admissible one-group omission against the exhaustive predicate.
func checkIsolationOracle(t *testing.T, groups []string, predicate int, admissible func(int) bool) {
	t.Helper()
	reproduces := func(mask int) bool { return predicate&(1<<mask) != 0 }
	session := probeSession{ctx: context.Background(), limit: 1 << len(groups), memo: map[string]string{},
		run: func(selected []string) string {
			subset := groupMask(groups, selected)
			switch {
			case !admissible(subset):
				return "inadmissible"
			case reproduces(subset):
				return "reproduced"
			default:
				return "not_reproduced"
			}
		}}
	report := isolationReport(Report{Outcome: "inconclusive"}, groups, &session)
	retained := groupMask(groups, report.Retained)
	if report.Outcome != "verified_1_minimal" || !admissible(retained) || !reproduces(retained) {
		t.Fatalf("predicate %016b yielded invalid reproducer %#v", predicate, report)
	}
	for i, group := range groups {
		if removed := retained &^ (1 << i); removed != retained && admissible(removed) && reproduces(removed) {
			t.Fatalf("predicate %016b still reproduced without %s in %#v", predicate, group, report)
		}
	}
}

// groupMask gives an oracle subset a stable bit identity in declaration order.
func groupMask(universe, selected []string) int {
	mask := 0
	for i, group := range universe {
		if slices.Contains(selected, group) {
			mask |= 1 << i
		}
	}
	return mask
}

// A configuration-rule probe cannot reproduce without a compatible snapshot for the attempt.
func TestRuleIsolationRequiresCompatibleConfigurationEvidence(t *testing.T) {
	document, request := isolationFixture()
	document.Rules = []protocol.Rule{{ID: "target", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}
	document.Assertions[0].ID = "behavior"
	request.Category = "rule"
	if err := Validate(document, request); err != nil {
		t.Fatal(err)
	}
	capture, err := captureIdentity(document, request.Artifact.Release)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := protocol.Snapshot{Header: protocol.Document("snapshot"), Application: document.Application, Environment: document.Environment,
		Release: request.Artifact.Release, Instance: "one", CapturePlan: capture, CapturedAt: "2026-12-02T00:00:00Z", ProfilesKnown: true}
	for _, trial := range []struct {
		name     string
		status   string
		behavior string
		evidence *protocol.Snapshot
		want     string
	}{
		{"missing snapshot", "completed", "pass", nil, "inconclusive"},
		{"target fails", "completed", "pass", &snapshot, "reproduced"},
		{"incomplete behavior", "completed", "missing", &snapshot, "inconclusive"},
		{"timeout", "timeout", "pass", &snapshot, "inconclusive"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			result := protocol.Result{Status: trial.status, Snapshot: trial.evidence,
				Assertions: []protocol.Assertion{{ID: "behavior", Outcome: trial.behavior}}}
			if outcome := classify(document, request, result); outcome != trial.want {
				t.Fatalf("got %s, expected %s", outcome, trial.want)
			}
		})
	}
	snapshot.ActiveProfiles = []string{"production"}
	result := protocol.Result{Status: "completed", Snapshot: &snapshot,
		Assertions: []protocol.Assertion{{ID: "behavior", Outcome: "fail"}}}
	if outcome := classify(document, request, result); outcome != "different_failure" {
		t.Fatalf("unrelated behavioral failure reproduced the rule: %s", outcome)
	}
	snapshot.Environment = "another"
	if outcome := classify(document, request, result); outcome != "inconclusive" {
		t.Fatalf("used snapshot from another environment: %s", outcome)
	}
}

// Resuming may reuse confirmed probes only within the configured freshness
// interval and the original experiment and runner context.
func TestProgressRequiresCompatibleFreshConfirmedEvidence(t *testing.T) {
	contract, request := isolationFixture()
	path := filepath.Join(t.TempDir(), "checkpoints")
	if _, err := OpenProgress(path, contract, request, "lab", true, time.Minute); err == nil {
		t.Fatal("resumed a missing directory")
	}
	initial, err := OpenProgress(path, contract, request, "lab", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenProgress(path, contract, request, "lab", false, 0); err == nil {
		t.Fatal("overwrote prior checkpoints")
	}
	if _, err := OpenProgress(path, contract, request, "lab", true, time.Minute); err == nil {
		t.Fatal("opened locked checkpoints")
	}
	groups := []string{"switch"}
	for _, probe := range []ExperimentProbe{{Changes: groups, Outcome: "reproduced"}, {Outcome: "inconclusive"}} {
		if err := initial.save(probe); err != nil {
			t.Fatal(err)
		}
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	progress, err := OpenProgress(path, contract, request, "lab", true, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := progress.Close(); err != nil {
			t.Error(err)
		}
	}()
	checkProgressReuse(t, progress, groups)
}

// checkProgressReuse requires conclusive evidence with matching context and freshness.
func checkProgressReuse(t *testing.T, progress *Progress, groups []string) {
	t.Helper()
	if outcome, err := progress.load(nil); err != nil || outcome != "" {
		t.Fatalf("unconfirmed evidence was reused: %q %v", outcome, err)
	}
	if outcome, err := progress.load(groups); err != nil || outcome != "reproduced" {
		t.Fatalf("confirmed evidence was not reused: %q %v", outcome, err)
	}
	incompatible := *progress
	incompatible.context = "other"
	if _, err := incompatible.load(groups); err == nil {
		t.Fatal("reused evidence from another runner")
	}
	expired := *progress
	expired.maxAge = time.Nanosecond
	if _, err := expired.load(groups); err == nil {
		t.Fatal("reused expired evidence")
	}
}

// checkBundleContractBinding checks the contract identity after rebuilding manifest digests.
func checkBundleContractBinding(t *testing.T, bundle Bundle) {
	t.Helper()
	bundle.Contract.Mode = protocol.Combined
	bundle.Contract.Rules = []protocol.Rule{{ID: "production", Operator: "activeProfile", Value: json.RawMessage(`"production"`)}}
	if err := validateBundle(bundle); err == nil || !strings.Contains(err.Error(), "does not match the contract and request") {
		t.Fatalf("accepted an isolation report issued for another mode: %v", err)
	}
}

// Bundle validation checks the isolation claim in addition to the stored
// file digests, so matching bytes alone cannot establish minimality.
func TestRegressionBundleChecksContentIntegrityAndMinimality(t *testing.T) {
	contract, request := isolationFixture()
	identity, err := experimentIdentity(contract, request)
	if err != nil {
		t.Fatal(err)
	}
	report := Report{Header: protocol.Document("isolationReport"), Outcome: "verified_1_minimal", Experiment: identity, Category: request.Category,
		Target: request.Target, Original: 2, Retained: []string{"switch", "extra"},
		Probes: []ExperimentProbe{{Changes: []string{}, Outcome: "not_reproduced"},
			{Changes: []string{"switch", "extra"}, Outcome: "reproduced"}, {Changes: []string{"switch"}, Outcome: "different_failure"}}}
	bundle := Bundle{Contract: contract, Request: request, Report: report}
	for _, trial := range []struct {
		name string
		edit func(*Report)
	}{
		{"unconfirmed", func(r *Report) { r.Outcome = "inconclusive" }},
		{"invalid order", func(r *Report) { r.Retained = []string{"extra", "switch"} }},
		{"duplicate evidence", func(r *Report) { r.Probes = append(r.Probes, r.Probes[0]) }},
		{"target absent on original", func(r *Report) { r.Probes[1].Outcome = "inconclusive" }},
		{"unknown admissible removal", func(r *Report) { r.Probes[2].Outcome = "inconclusive" }},
		{"inconsistent reduced claim", func(r *Report) { r.Outcome = "confirmed_reduced" }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			candidate := bundle
			candidate.Report.Probes = slices.Clone(report.Probes)
			trial.edit(&candidate.Report)
			if err := validateBundle(candidate); err == nil {
				t.Fatal("accepted unsupported regression evidence")
			}
		})
	}
	checkBundleContractBinding(t, bundle)
	directory := filepath.Join(t.TempDir(), "bundle")
	if err := CreateBundle(directory, bundle); err != nil {
		t.Fatal(err)
	}
	if err := CreateBundle(directory, bundle); err == nil {
		t.Fatal("overwrote an existing bundle")
	}
	actual, err := ReadBundle(directory)
	if err != nil || !reflect.DeepEqual(actual, bundle) {
		t.Fatalf("unexpected bundle round trip: %#v %v", actual, err)
	}
	extra := filepath.Join(directory, "extra")
	if err := os.WriteFile(extra, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBundle(directory); err == nil {
		t.Fatal("accepted an unlisted file")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, bundleContract), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBundle(directory); err == nil {
		t.Fatal("accepted a modified document")
	}
	checkBundleDocumentKinds(t, bundle)
}

// checkBundleDocumentKinds verifies that a matching digest cannot bypass the document kind check.
func checkBundleDocumentKinds(t *testing.T, bundle Bundle) {
	t.Helper()
	for _, name := range []string{bundleContract, bundleExperiment, bundleIsolation} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle")
			if err := CreateBundle(path, bundle); err != nil {
				t.Fatal(err)
			}
			manifestPath := filepath.Join(path, "manifest.json")
			manifest, err := protocol.Load[Manifest](manifestPath, "bundleManifest")
			if err != nil {
				t.Fatal(err)
			}
			invalid := []byte(`{"schemaVersion":1,"kind":"wrong-document-kind"}`)
			manifest.Files[name] = fileDigest(invalid)
			if err := os.WriteFile(filepath.Join(path, name), invalid, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(manifestPath); err != nil {
				t.Fatal(err)
			}
			if err := protocol.Write(manifestPath, manifest); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadBundle(path); err == nil || !strings.Contains(err.Error(), "unsupported document kind") {
				t.Fatalf("matching digest bypassed document validation: %v", err)
			}
		})
	}
}
