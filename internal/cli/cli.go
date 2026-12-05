// Package cli translates user-selected operations into validated ConfigVerity workflows.
package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// Version identifies the CLI build and can be set by the release linker flags.
var Version = "1.0.0"

// resultStatus carries a nonzero process status after a verification report has already been emitted.
type resultStatus struct{ code int }

// Error satisfies Cobra's error interface without exposing evidence in diagnostic text.
func (status resultStatus) Error() string { return "verification did not pass" }

// Run executes a CLI invocation and returns its process exit status. Reported
// outcomes carry their own status; invocation and execution errors return 2.
func Run(ctx context.Context) int {
	if err := Root().ExecuteContext(ctx); err != nil {
		var status resultStatus
		if errors.As(err, &status) {
			return status.code
		}
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

// Root builds an independent command tree for one invocation or schema inspection.
func Root() *cobra.Command {
	root := &cobra.Command{
		Use: "configverity", Short: "Verify selected configuration and application behavior",
		Long:          "Verify selected configuration and application behavior. Contracts require an explicit mode: behavior-only, configuration-only, or combined.",
		SilenceErrors: true, SilenceUsage: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(prepareCommand(), validateCommand(), explainCommand(), verifyCommand(), compareCommand(), matrixCommand(),
		isolateCommand(), bundleCommand(), replayCommand(), gateCommand(), importCommand(), diagnoseCommand(), initCommand())
	root.AddCommand(&cobra.Command{Use: "version", Short: "Print the CLI version", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(command.OutOrStdout(), Version)
			return err
		}})
	return root
}

// contract consumes only a validated versioned application contract.
func contract(path string) (protocol.Contract, error) {
	document, err := protocol.Load[protocol.Contract](path, "contract")
	if err == nil {
		err = protocol.ValidateContract(document)
	}
	return document, err
}

// configurationContract enforces the mode boundary for standalone snapshot operations.
func configurationContract(path string) (protocol.Contract, error) {
	document, err := contract(path)
	if err == nil && document.Mode == protocol.BehaviorOnly {
		err = errors.New("behavior-only contracts do not authorize a configuration verification operation")
	}
	return document, err
}

// snapshot decodes the wire document; callers validate its intended verification scope.
func snapshot(path string) (protocol.Snapshot, error) {
	return protocol.Load[protocol.Snapshot](path, "snapshot")
}

// outputFlag registers the common exclusive file destination or stdout selector.
func outputFlag(command *cobra.Command) *string {
	return command.Flags().StringP("output", "o", "-", "Write output to a new file, or - for standard output")
}

// formatFlag gives reporting commands the same terminal default and format syntax.
func formatFlag(command *cobra.Command) *string {
	return command.Flags().String("format", "terminal", "Report format: terminal, json, or markdown")
}

// prepareCommand emits a release-specific capture plan for a configuration-bearing contract.
func prepareCommand() *cobra.Command {
	command := &cobra.Command{Use: "prepare CONTRACT RELEASE", Short: "Generate a capture plan", Args: cobra.ExactArgs(2)}
	output := outputFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		document, err := configurationContract(args[0])
		if err != nil {
			return err
		}
		plan, err := protocol.MakeCapture(document, args[1])
		if err != nil {
			return err
		}
		return protocol.Write(*output, plan)
	}
	return command
}

// validateCommand checks the document kinds accepted at the public validation boundary.
func validateCommand() *cobra.Command {
	command := &cobra.Command{Use: "validate DOCUMENT", Short: "Validate a versioned protocol document", Args: cobra.ExactArgs(1)}
	kind := command.Flags().String("kind", "contract", "Document kind")
	command.RunE = func(command *cobra.Command, args []string) error {
		var err error
		switch *kind {
		case "contract":
			var document protocol.Contract
			document, err = contract(args[0])
			if err == nil && document.Matrix != nil {
				_, err = verify.Plan(document)
			}
		case "capturePlan":
			var plan protocol.CapturePlan
			plan, err = protocol.Load[protocol.CapturePlan](args[0], *kind)
			if err == nil {
				err = protocol.ValidateCapture(plan)
			}
		case "snapshot":
			var document protocol.Snapshot
			document, err = snapshot(args[0])
			if err == nil {
				err = protocol.ValidateSnapshot(document)
			}
		case "behavioralResult":
			var document protocol.BehavioralResult
			document, err = protocol.Load[protocol.BehavioralResult](args[0], *kind)
			if err == nil {
				err = protocol.ValidateAssertions(document.Assertions)
			}
		default:
			return errors.New("unsupported validation kind")
		}
		if err == nil {
			_, err = fmt.Fprintln(command.OutOrStdout(), "valid")
		}
		return err
	}
	return command
}

// explainCommand projects safe provenance from compatible evidence without repeating the value.
func explainCommand() *cobra.Command {
	command := &cobra.Command{Use: "explain CONTRACT SNAPSHOT OBSERVATION", Short: "Show safe provenance for a selected observation", Args: cobra.ExactArgs(3)}
	output := outputFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		document, err := configurationContract(args[0])
		if err != nil {
			return err
		}
		captured, err := snapshot(args[1])
		if err != nil {
			return err
		}
		observations, err := verify.Snapshot(document, captured)
		if err != nil {
			return err
		}
		item, exists := observations[args[2]]
		if !exists {
			return errors.New("selected observation evidence is unavailable")
		}
		item.Value = nil
		return protocol.Write(*output, item)
	}
	return command
}

// verifyCommand checks permanent configuration rules without making a behavioral claim.
func verifyCommand() *cobra.Command {
	command := &cobra.Command{Use: "verify CONTRACT SNAPSHOT", Short: "Evaluate permanent configuration requirements", Args: cobra.ExactArgs(2)}
	output, format := outputFlag(command), formatFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		document, err := configurationContract(args[0])
		if err != nil {
			return err
		}
		captured, err := snapshot(args[1])
		if err != nil {
			return err
		}
		report, err := verify.Permanent(document, captured)
		if err != nil {
			return err
		}
		report.Mode = protocol.ConfigurationOnly
		return emit(*output, *format, report)
	}
	return command
}

// compareCommand compares compatible scoped snapshots and reports configuration evidence only.
func compareCommand() *cobra.Command {
	command := &cobra.Command{Use: "compare CONTRACT PREVIOUS CANDIDATE", Short: "Compare compatible runtime observations", Args: cobra.ExactArgs(3)}
	output, format := outputFlag(command), formatFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		document, err := configurationContract(args[0])
		if err != nil {
			return err
		}
		previous, err := snapshot(args[1])
		if err != nil {
			return err
		}
		candidate, err := snapshot(args[2])
		if err != nil {
			return err
		}
		report, err := verify.Compare(document, previous, candidate)
		if err != nil {
			return err
		}
		report.Mode = protocol.ConfigurationOnly
		return emit(*output, *format, report)
	}
	return command
}

// matrixCommand separates offline plan and verification actions from trusted runner execution.
func matrixCommand() *cobra.Command {
	command := &cobra.Command{Use: "matrix", Short: "Plan and verify compatibility experiments"}
	plan := &cobra.Command{Use: "plan CONTRACT", Short: "Plan compatible artifact and configuration cells", Args: cobra.ExactArgs(1)}
	output := outputFlag(plan)
	plan.RunE = func(_ *cobra.Command, args []string) error {
		document, err := contract(args[0])
		if err != nil {
			return err
		}
		matrix, err := verify.Plan(document)
		if err != nil {
			return err
		}
		return protocol.Write(*output, matrix)
	}
	matrixVerify := &cobra.Command{Use: "verify CONTRACT PLAN [RESULT...]", Short: "Verify experiment evidence and deployment paths", Args: cobra.MinimumNArgs(2)}
	reportOutput, format := outputFlag(matrixVerify), formatFlag(matrixVerify)
	matrixVerify.RunE = func(_ *cobra.Command, args []string) error {
		document, err := contract(args[0])
		if err != nil {
			return err
		}
		matrix, err := matrixPlanFor(document, args[1])
		if err != nil {
			return err
		}
		results, err := loadResults(args[2:])
		if err != nil {
			return err
		}
		report, err := verify.ReportMatrix(document, matrix, results)
		if err != nil {
			return err
		}
		return emitMatrix(*reportOutput, *format, report)
	}
	command.AddCommand(plan, matrixRunCommand(), matrixVerify)
	return command
}

// matrixPlanFor requires the supplied plan to derive from the current contract before admitting results.
func matrixPlanFor(document protocol.Contract, path string) (protocol.Plan, error) {
	plan, err := protocol.Load[protocol.Plan](path, "experimentPlan")
	if err != nil {
		return protocol.Plan{}, err
	}
	return plan, verify.VerifyPlan(document, plan)
}

// loadResults decodes explicitly named attempt documents for subsequent identity checks.
func loadResults(paths []string) ([]protocol.Result, error) {
	results := make([]protocol.Result, 0, len(paths))
	for _, path := range paths {
		result, err := protocol.Load[protocol.Result](path, "experimentResult")
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

// emitMatrix preserves the full machine report and projects stable cell and path summaries for readers.
func emitMatrix(output, format string, report verify.MatrixReport) error {
	if format == "json" {
		if err := protocol.Write(output, report); err != nil {
			return err
		}
		return exitFor(report.Outcome)
	}
	var checks []protocol.Finding
	for _, id := range slices.Sorted(maps.Keys(report.Cells)) {
		checks = append(checks, verify.Check(id, report.Cells[id].Outcome, "cell"))
	}
	for _, id := range slices.Sorted(maps.Keys(report.Paths)) {
		checks = append(checks, verify.Check(id, report.Paths[id], "path"))
	}
	return emit(output, format, protocol.Findings{Header: report.Header, Outcome: report.Outcome, Mode: report.Mode, Checks: checks})
}

// emit writes the report before signaling its status so callers can retain failed and incomplete evidence.
func emit(output, format string, report protocol.Findings) error {
	if format == "json" {
		if err := protocol.Write(output, report); err != nil {
			return err
		}
		return exitFor(report.Outcome)
	}
	if format != "terminal" && format != "markdown" {
		return errors.New("unsupported report format")
	}
	var body strings.Builder
	if format == "markdown" {
		fmt.Fprintf(&body, "## ConfigVerity\n\nOutcome **%s**\n\n", report.Outcome)
	} else {
		fmt.Fprintln(&body, report.Outcome)
	}
	if report.Mode != "" {
		fmt.Fprintf(&body, "Verification mode %s\n\n", report.Mode)
	}
	for _, check := range report.Checks {
		if format == "markdown" {
			fmt.Fprintf(&body, "- `%s` **%s** %s\n", check.ID, check.Outcome, check.Reason)
		} else {
			fmt.Fprintf(&body, "%s %s %s\n", check.Outcome, check.ID, check.Reason)
		}
	}
	if body.Len() > protocol.DocumentLimit {
		return errors.New("report exceeds output limit")
	}
	var err error
	if output == "-" {
		_, err = fmt.Fprint(os.Stdout, body.String())
	} else {
		err = protocol.WriteBytes(output, []byte(body.String()))
	}
	if err != nil {
		return err
	}
	return exitFor(report.Outcome)
}

// exitFor preserves confirmed violations as status 1 and maps incomplete evidence
// to status 2. Callers emit the report before returning the status.
func exitFor(outcome string) error {
	switch outcome {
	case verify.Pass:
		return nil
	case verify.Violation:
		return resultStatus{code: 1}
	default:
		return resultStatus{code: 2}
	}
}
