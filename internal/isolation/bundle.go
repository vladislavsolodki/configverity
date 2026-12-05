package isolation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/protocol"
)

const (
	// bundleContract names the policy and evidence declarations used by the reproducer.
	bundleContract = "contract.json"
	// bundleExperiment names the artifact, baseline and change-group recipe.
	bundleExperiment = "experiment.json"
	// bundleIsolation names the confirmed outcome and probe evidence.
	bundleIsolation = "isolation.json"
)

// Manifest records the expected digest of each required regression bundle document.
type Manifest struct {
	protocol.Header
	Files map[string]string `json:"files"`
}

// Bundle binds the original contract and isolation request to the corresponding report.
type Bundle struct {
	Contract protocol.Contract
	Request  Request
	Report   Report
}

// ReplayReport records the selected failure, tested artifact, and replay outcome.
type ReplayReport struct {
	protocol.Header
	Outcome  string            `json:"outcome"`
	Target   string            `json:"target"`
	Original protocol.Artifact `json:"originalArtifact"`
	Tested   protocol.Artifact `json:"testedArtifact"`
}

// CreateBundle validates the reproducer and writes the expected documents to a new directory.
func CreateBundle(directory string, bundle Bundle) error {
	if err := validateBundle(bundle); err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("bundle directory could not be created exclusively")
	}
	files := map[string]any{bundleContract: bundle.Contract, bundleExperiment: bundle.Request, bundleIsolation: bundle.Report}
	manifest := Manifest{Header: protocol.Document("bundleManifest"), Files: map[string]string{}}
	for name, content := range files {
		path := filepath.Join(directory, name)
		if err := protocol.Write(path, content); err != nil {
			return err
		}
		data, err := protocol.ReadFile(path)
		if err != nil {
			return err
		}
		manifest.Files[name] = fileDigest(data)
	}
	return protocol.Write(filepath.Join(directory, "manifest.json"), manifest)
}

// ReadBundle verifies layout, document digests, and reproducer evidence. Integrity checks
// do not establish that the producer or any requested execution is trusted.
func ReadBundle(directory string) (Bundle, error) {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() {
		return Bundle{}, errors.New("bundle is not a regular directory")
	}
	manifest, err := protocol.Load[Manifest](filepath.Join(directory, "manifest.json"), "bundleManifest")
	if err != nil {
		return Bundle{}, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 4 || len(manifest.Files) != 3 {
		return Bundle{}, errors.New("unexpected bundle contents")
	}
	docs := map[string][]byte{}
	for _, name := range []string{bundleContract, bundleExperiment, bundleIsolation} {
		data, err := protocol.ReadFile(filepath.Join(directory, name))
		if err != nil || manifest.Files[name] != fileDigest(data) {
			return Bundle{}, errors.New("bundle integrity check failed")
		}
		docs[name] = data
	}
	contract, err := protocol.Decode[protocol.Contract](docs[bundleContract], "contract")
	if err != nil {
		return Bundle{}, err
	}
	request, err := protocol.Decode[Request](docs[bundleExperiment], "isolationRequest")
	if err != nil {
		return Bundle{}, err
	}
	report, err := protocol.Decode[Report](docs[bundleIsolation], "isolationReport")
	if err != nil {
		return Bundle{}, err
	}
	bundle := Bundle{Contract: contract, Request: request, Report: report}
	return bundle, validateBundle(bundle)
}

// fileDigest hashes the published bytes; the manifest is checked before decoding individual documents.
func fileDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// validateBundle checks that the bundle can substantiate its report even if all file digests match.
func validateBundle(bundle Bundle) error {
	if err := protocol.ValidateContract(bundle.Contract); err != nil {
		return err
	}
	if err := Validate(bundle.Contract, bundle.Request); err != nil {
		return err
	}
	report, request := bundle.Report, bundle.Request
	identity, err := experimentIdentity(bundle.Contract, request)
	if err != nil {
		return err
	}
	if report.Experiment != identity {
		return errors.New("isolation report does not match the contract and request")
	}
	if report.Target != request.Target || report.Category != request.Category || report.Original != len(request.Changes) ||
		!slices.Contains([]string{"verified_1_minimal", "confirmed_reduced", "confirmed_original"}, report.Outcome) ||
		len(report.Probes) > request.Budget.MaxExperiments {
		return errors.New("bundle requires a confirmed matching isolation report")
	}
	if !validGroupOrder(request, report.Retained) {
		return errors.New("invalid retained change groups")
	}
	probes, err := validatedProbes(request, report.Probes)
	if err != nil {
		return err
	}
	if probes[""] != "not_reproduced" || probes[strings.Join(allGroups(request), ",")] != "reproduced" ||
		probes[strings.Join(report.Retained, ",")] != "reproduced" {
		return errors.New("bundle does not substantiate the claimed reproducer")
	}
	if report.Outcome == "confirmed_original" && len(report.Retained) != report.Original ||
		report.Outcome == "confirmed_reduced" && len(report.Retained) >= report.Original {
		return errors.New("inconsistent reduction outcome")
	}
	if report.Outcome == "verified_1_minimal" {
		return validateMinimality(request, report.Retained, probes)
	}
	return nil
}

// validatedProbes indexes bounded probe evidence and checks that each subset can have its recorded outcome.
func validatedProbes(request Request, declared []ExperimentProbe) (map[string]string, error) {
	probes := map[string]string{}
	for _, probe := range declared {
		key := strings.Join(probe.Changes, ",")
		if probes[key] != "" || !validGroupOrder(request, probe.Changes) ||
			!slices.Contains([]string{"not_reproduced", "reproduced", "different_failure", "inconclusive", "execution_error"}, probe.Outcome) {
			return nil, errors.New("invalid isolation probe evidence")
		}
		probes[key] = probe.Outcome
	}
	return probes, nil
}

// validateMinimality independently checks the removal evidence required by a 1-minimal claim.
func validateMinimality(request Request, retained []string, probes map[string]string) error {
	for i := range retained {
		remaining := slices.Delete(slices.Clone(retained), i, i+1)
		if _, err := Materialize(request, remaining); err != nil {
			continue
		}
		outcome := probes[strings.Join(remaining, ",")]
		if outcome != "not_reproduced" && outcome != "different_failure" {
			return errors.New("bundle does not substantiate minimality")
		}
	}
	return nil
}

// validGroupOrder requires a duplicate-free subsequence of the original request's declared groups.
func validGroupOrder(request Request, ids []string) bool {
	expected := allGroups(request)
	expected = slices.DeleteFunc(expected, func(id string) bool { return !slices.Contains(ids, id) })
	if !slices.Equal(expected, ids) {
		return false
	}
	_, err := Materialize(request, ids)
	return err == nil
}

// Replay tests the retained changes for the original failure under a separately trusted runner.
// An explicitly supplied replacement artifact still has to satisfy the request and its evidence checks.
func Replay(ctx context.Context, bundle Bundle, runner execution.Runner, replacement *protocol.Artifact) (ReplayReport, error) {
	request := bundle.Request
	report := ReplayReport{Header: protocol.Document("replayReport"), Target: request.Target, Original: request.Artifact, Tested: request.Artifact}
	if replacement != nil {
		request.Artifact, report.Tested = *replacement, *replacement
	}
	if err := Validate(bundle.Contract, request); err != nil {
		return report, err
	}
	digest, err := experimentIdentity(bundle.Contract, request)
	if err != nil {
		return report, err
	}
	captureDigest, err := captureIdentity(bundle.Contract, request.Artifact.Release)
	if err != nil {
		return report, err
	}
	active, stop := context.WithTimeout(ctx, time.Duration(request.Budget.TotalMillis)*time.Millisecond)
	defer stop()
	report.Outcome = Probe(active, bundle.Contract, runner, request, bundle.Report.Retained, digest, captureDigest)
	return report, nil
}
