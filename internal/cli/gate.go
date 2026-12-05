package cli

import (
	"errors"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// gateCommand evaluates an independently supplied policy using the declared configuration and matrix evidence.
func gateCommand() *cobra.Command {
	command := &cobra.Command{Use: "gate CONTRACT POLICY [BASELINE CANDIDATE]", Short: "Evaluate release requirements and exact transition approvals", Args: cobra.RangeArgs(2, 4)}
	planPath := command.Flags().String("plan", "", "Compatibility experiment plan")
	results := command.Flags().StringArray("result", nil, "Experiment result document")
	replicas := command.Flags().StringArray("instance", nil, "Additional candidate instance snapshot")
	clock := command.Flags().String("at", "", "Explicit RFC3339 verification clock")
	output, format := outputFlag(command), formatFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		document, err := contract(args[0])
		if err != nil {
			return err
		}
		gate, err := loadStandaloneGate(document, args, *replicas, *clock)
		if err != nil {
			return err
		}
		now := gate.now()
		var matrix *verify.MatrixReport
		if *planPath != "" {
			report, err := gateCompatibility(document, gate.policy, *planPath, *results, now)
			if err != nil {
				return err
			}
			matrix = &report
		} else if len(*results) > 0 {
			return errors.New("experiment results require their plan")
		}
		report, err := verify.Gate(document, gate.policy, gate.baseline, gate.candidate, gate.instances, matrix, now)
		if err != nil {
			return err
		}
		return emit(*output, *format, report)
	}
	return command
}

// loadStandaloneGate validates the separate policy and optional snapshot paths for offline verification.
func loadStandaloneGate(document protocol.Contract, args, instances []string, clock string) (*diagnosisGate, error) {
	options := diagnosisOptions{policy: args[1], at: clock, instances: instances}
	switch len(args) {
	case 2:
	case 4:
		options.baseline, options.candidate = args[2], args[3]
	default:
		return nil, errors.New("specify both baseline and candidate snapshots")
	}
	gate, err := readDiagnosisGate(document, options)
	if err != nil {
		return nil, err
	}
	if gate.clock == nil {
		return nil, errors.New("gate requires a valid explicit verification clock")
	}
	return gate, nil
}

// gateCompatibility checks policy scope before admitting matrix results to the gate.
func gateCompatibility(contract protocol.Contract, policy verify.GatePolicy, path string, evidence []string,
	clock time.Time) (verify.MatrixReport, error) {
	plan, err := matrixPlanFor(contract, path)
	if err != nil {
		return verify.MatrixReport{}, err
	}
	results, err := loadResults(evidence)
	if err != nil {
		return verify.MatrixReport{}, err
	}
	return gateMatrix(contract, policy, plan, results, clock)
}

// gateMatrix applies the release clock to attempt and snapshot freshness before evaluating required cells.
func gateMatrix(contract protocol.Contract, policy verify.GatePolicy, plan protocol.Plan, results []protocol.Result,
	clock time.Time) (verify.MatrixReport, error) {
	report, err := verify.ReportMatrix(contract, plan, results)
	if err != nil {
		return verify.MatrixReport{}, err
	}
	fresh := slices.DeleteFunc(slices.Clone(results), func(result protocol.Result) bool {
		return !verify.EvidenceFresh(result.RecordedAt, clock, policy.MaxAgeMillis) ||
			result.Snapshot != nil && !verify.EvidenceFresh(result.Snapshot.CapturedAt, clock, policy.MaxAgeMillis)
	})
	if len(fresh) != len(results) {
		report, err = verify.ReportMatrix(contract, plan, fresh)
		if err != nil {
			return verify.MatrixReport{}, err
		}
	}
	if err := validateGateMatrixScope(contract, policy, plan); err != nil {
		return verify.MatrixReport{}, err
	}
	return report, nil
}

// validateGateMatrixScope requires the policy releases to be represented by the appropriate experiment evidence.
func validateGateMatrixScope(contract protocol.Contract, policy verify.GatePolicy, plan protocol.Plan) error {
	required := len(policy.Paths)+len(policy.Cells) > 0
	if (len(contract.Assertions) > 0 || required) && !includesCandidate(plan, policy) {
		return errors.New("required paths or cells must include candidate release evidence")
	}
	if required && !slices.ContainsFunc(plan.Artifacts, func(a protocol.Artifact) bool { return a.Release == policy.Previous }) {
		return errors.New("the experiment plan must include the release policy's previous artifact")
	}
	return nil
}

// includesCandidate checks that the gate's required compatibility evidence includes the candidate release.
func includesCandidate(plan protocol.Plan, policy verify.GatePolicy) bool {
	releases := map[string]string{}
	for _, artifact := range plan.Artifacts {
		releases[artifact.ID] = artifact.Release
	}
	cellReleases := map[string]string{}
	for _, cell := range plan.Cells {
		cellReleases[cell.ID] = releases[cell.Artifact]
	}
	candidate := func(cell string) bool { return cellReleases[cell] == policy.Candidate }
	if slices.ContainsFunc(policy.Cells, candidate) {
		return true
	}
	for _, path := range plan.Paths {
		if slices.Contains(policy.Paths, path.ID) && slices.ContainsFunc(path.Cells, candidate) {
			return true
		}
	}
	return false
}
