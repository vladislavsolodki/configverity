package cli

import (
	"errors"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// diagnosisGate holds release policy and independent snapshots separately from experiment results.
type diagnosisGate struct {
	policy              verify.GatePolicy
	baseline, candidate protocol.Snapshot
	instances           []protocol.Snapshot
	clock               *time.Time
}

// loadDiagnosisGate returns no gate when the caller supplied no policy, leaving the release decision incomplete.
func loadDiagnosisGate(document protocol.Contract, options diagnosisOptions) (*diagnosisGate, error) {
	if options.policy == "" {
		return nil, nil
	}
	gate, err := readDiagnosisGate(document, options)
	if err != nil {
		return nil, err
	}
	_, err = verify.Gate(document, gate.policy, gate.baseline, gate.candidate, gate.instances, nil, gate.now())
	return gate, err
}

// readDiagnosisGate binds policy and evidence to the selected contract before execution.
func readDiagnosisGate(document protocol.Contract, options diagnosisOptions) (*diagnosisGate, error) {
	policy, err := protocol.Load[verify.GatePolicy](options.policy, "gatePolicy")
	if err != nil {
		return nil, err
	}
	gate := &diagnosisGate{policy: policy}
	if err := gate.loadSnapshots(document.Mode, options); err != nil {
		return nil, err
	}
	if options.at != "" {
		clock, err := time.Parse(time.RFC3339Nano, options.at)
		if err != nil {
			return nil, errors.New("gate requires a valid explicit verification clock")
		}
		gate.clock = &clock
	}
	return gate, nil
}

// loadSnapshots applies the evidence-mode boundary before loading caller-supplied snapshot files.
func (gate *diagnosisGate) loadSnapshots(mode string, options diagnosisOptions) error {
	if mode == protocol.BehaviorOnly {
		if options.baseline != "" || options.candidate != "" || len(options.instances) != 0 {
			return errors.New("behavior-only verification does not accept configuration snapshots")
		}
		return nil
	}
	if options.baseline == "" || options.candidate == "" {
		return errors.New("configuration release verification requires baseline and candidate snapshots")
	}
	var err error
	gate.baseline, err = snapshot(options.baseline)
	if err != nil {
		return err
	}
	gate.candidate, err = snapshot(options.candidate)
	if err != nil {
		return err
	}
	for _, path := range options.instances {
		instance, err := snapshot(path)
		if err != nil {
			return err
		}
		gate.instances = append(gate.instances, instance)
	}
	return nil
}

// now uses the supplied verification clock when set and otherwise reads the clock at evaluation.
func (gate diagnosisGate) now() time.Time {
	if gate.clock != nil {
		return *gate.clock
	}
	return time.Now()
}

// evaluateGate records the release policy outcome and preserves the scope of each independent snapshot.
func (report *DiagnosisReport) evaluateGate(document protocol.Contract, plan protocol.Plan, results []protocol.Result, gate *diagnosisGate) error {
	clock := gate.now()
	matrix, err := gateMatrix(document, gate.policy, plan, results, clock)
	if err != nil {
		return err
	}
	decision, err := verify.Gate(document, gate.policy, gate.baseline, gate.candidate, gate.instances, &matrix, clock)
	if err != nil {
		return err
	}
	report.Matrix, report.ReleaseGate = &matrix, &decision
	report.appendObservationMetadata("approved-baseline", "", gate.baseline)
	report.appendObservationMetadata("independent-candidate", "", gate.candidate)
	for _, instance := range gate.instances {
		report.appendObservationMetadata("post-deployment-instance", "", instance)
	}
	return nil
}
