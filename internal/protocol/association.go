package protocol

import (
	"errors"
	"time"
)

// AssociateSnapshot digests a result and its snapshot without the association field itself.
// A snapshot predating the start of the attempt cannot be associated.
func AssociateSnapshot(result Result) (string, error) {
	if result.Snapshot == nil {
		return "", errors.New("snapshot association requires a snapshot")
	}
	started, startErr := time.Parse(time.RFC3339Nano, result.RecordedAt)
	captured, captureErr := time.Parse(time.RFC3339Nano, result.Snapshot.CapturedAt)
	if startErr != nil || captureErr != nil || captured.Before(started) {
		return "", errors.New("snapshot predates the execution attempt or has an invalid timestamp")
	}
	result.SnapshotAssociation = ""
	return Digest(result)
}

// ValidateSnapshotAssociation enforces the declared evidence mode and checks that any
// attached snapshot matches its exact attempt. The digest is an integrity check, not an attestation.
func ValidateSnapshotAssociation(mode string, result Result) error {
	if result.Snapshot == nil && result.SnapshotAssociation == "" {
		return nil
	}
	if mode == BehaviorOnly {
		return errors.New("behavior-only experiment results do not accept snapshots")
	}
	expected, err := AssociateSnapshot(result)
	if err != nil {
		return err
	}
	if expected != result.SnapshotAssociation {
		return errors.New("snapshot association does not match the execution attempt")
	}
	return nil
}
