package isolation

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// Progress owns the checkpoint directory lock during an isolation run.
type Progress struct {
	directory string
	request   string
	policy    string
	context   string
	maxAge    time.Duration
	reuse     bool
}

// checkpoint records a classified probe with the identities and time needed to check reuse.
type checkpoint struct {
	protocol.Header
	Request string          `json:"request"`
	Policy  string          `json:"policy"`
	Context string          `json:"context"`
	At      string          `json:"recordedAt"`
	Probe   ExperimentProbe `json:"probe"`
}

// OpenProgress opens an exclusive checkpoint directory and configures bounded, identity-checked reuse.
func OpenProgress(directory string, contract protocol.Contract, request Request, context string,
	reuse bool, maxAge time.Duration) (*Progress, error) {
	if reuse {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || maxAge <= 0 {
			return nil, errors.New("resume requires a trusted progress directory and freshness period")
		}
	} else if err := os.Mkdir(directory, 0700); err != nil {
		return nil, errors.New("progress directory could not be created exclusively")
	}
	requestDigest, err := protocol.Digest(request)
	if err != nil {
		return nil, err
	}
	policyDigest, err := protocol.Digest(contract)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(filepath.Join(directory, ".running"), 0700); err != nil {
		return nil, errors.New("progress directory is locked")
	}
	return &Progress{directory: directory, request: requestDigest, policy: policyDigest, context: context, maxAge: maxAge, reuse: reuse}, nil
}

// Close releases the lock while retaining checkpoints for a later explicit resume.
func (progress *Progress) Close() error {
	return os.Remove(filepath.Join(progress.directory, ".running"))
}

// path derives the checkpoint name from the ordered subset rather than untrusted input paths.
func (progress *Progress) path(groups []string) (string, error) {
	digest, err := protocol.Digest(append([]string{}, groups...))
	if err != nil {
		return "", err
	}
	return filepath.Join(progress.directory, digest[len("sha256:"):]+".json"), nil
}

// load requires an explicitly resumed, fresh, compatible checkpoint with a completed classification.
func (progress *Progress) load(groups []string) (string, error) {
	if progress == nil || !progress.reuse {
		return "", nil
	}
	path, err := progress.path(groups)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	value, err := protocol.Load[checkpoint](path, "isolationCheckpoint")
	if err != nil || value.Request != progress.request || value.Policy != progress.policy || value.Context != progress.context ||
		!slices.Equal(groups, value.Probe.Changes) ||
		!slices.Contains([]string{"not_reproduced", "different_failure", "reproduced"}, value.Probe.Outcome) {
		return "", errors.New("stored isolation evidence is incompatible")
	}
	recorded, err := time.Parse(time.RFC3339Nano, value.At)
	now := time.Now()
	if err != nil || recorded.After(now.Add(time.Second)) || now.Sub(recorded) > progress.maxAge {
		return "", errors.New("stored isolation evidence is outside the configured freshness interval")
	}
	return value.Probe.Outcome, nil
}

// save records only stable classifications, leaving interrupted and inconclusive probes retryable.
func (progress *Progress) save(probe ExperimentProbe) error {
	if progress == nil || !slices.Contains([]string{"not_reproduced", "different_failure", "reproduced"}, probe.Outcome) {
		return nil
	}
	path, err := progress.path(probe.Changes)
	if err != nil {
		return err
	}
	return protocol.Write(path, checkpoint{Header: protocol.Document("isolationCheckpoint"),
		Request: progress.request, Policy: progress.policy, Context: progress.context,
		At: time.Now().UTC().Format(time.RFC3339Nano), Probe: probe})
}
