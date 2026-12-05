package protocol

import "testing"

// Each mode requires its declared evidence and rejects contradictory declarations before planning.
func TestVerificationModeRequiresItsDeclaredEvidence(t *testing.T) {
	assertion := AssertionSpec{ID: "runtime-test", Source: "structured", Required: true}
	observation := ObservationSpec{ID: "setting", Kind: "environment", Type: "string", Export: "value", Required: true,
		Bindings: map[string]string{"*": "app.setting"}}
	for _, trial := range []struct {
		name         string
		mode         string
		assertions   []AssertionSpec
		observations []ObservationSpec
		valid        bool
	}{
		{"behavior", BehaviorOnly, []AssertionSpec{assertion}, nil, true},
		{"configuration", ConfigurationOnly, nil, []ObservationSpec{observation}, true},
		{"both", Combined, []AssertionSpec{assertion}, []ObservationSpec{observation}, true},
		{"empty behavior", BehaviorOnly, nil, nil, false},
		{"empty configuration", ConfigurationOnly, nil, nil, false},
		{"behavior with configuration", BehaviorOnly, []AssertionSpec{assertion}, []ObservationSpec{observation}, false},
		{"configuration with behavior", ConfigurationOnly, []AssertionSpec{assertion}, []ObservationSpec{observation}, false},
		{"combined missing configuration", Combined, []AssertionSpec{assertion}, nil, false},
		{"combined missing behavior", Combined, nil, []ObservationSpec{observation}, false},
		{"missing mode", "", []AssertionSpec{assertion}, nil, false},
		{"unknown mode", "automatic", []AssertionSpec{assertion}, nil, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			contract := Contract{Application: "example", Environment: "test", Mode: trial.mode,
				Assertions: trial.assertions, Observations: trial.observations}
			if err := ValidateContract(contract); (err == nil) != trial.valid {
				t.Fatalf("expected valid=%t, got %v", trial.valid, err)
			}
		})
	}
}

// An association digest alone cannot establish that the referenced snapshot exists.
func TestSnapshotAssociationRejectsDigestWithoutEvidence(t *testing.T) {
	if err := ValidateSnapshotAssociation(Combined, Result{SnapshotAssociation: "sha256:unused"}); err == nil {
		t.Fatal("accepted an association with no snapshot")
	}
	if err := ValidateSnapshotAssociation(BehaviorOnly, Result{Snapshot: &Snapshot{}}); err == nil {
		t.Fatal("accepted a snapshot outside the behavior-only evidence scope")
	}
	snapshot := Snapshot{CapturedAt: "2026-12-02T00:00:00Z"}
	if err := ValidateSnapshotAssociation(Combined, Result{Snapshot: &snapshot, RecordedAt: snapshot.CapturedAt}); err == nil {
		t.Fatal("accepted an unassociated snapshot")
	}
}
