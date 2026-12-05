package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/protocol"
	"github.com/vladislavsolodki/configverity/internal/verify"
)

// matrixRunCommand takes a separately authorized runner and requires explicit opt-in to attempt reuse.
func matrixRunCommand() *cobra.Command {
	command := &cobra.Command{Use: "run CONTRACT PLAN", Short: "Execute a matrix with a trusted local runner", Args: cobra.ExactArgs(2)}
	runnerPath := command.Flags().String("runner", "", "Trusted local runner definition")
	resultsPath := command.Flags().String("results", "", "Dedicated directory for experiment results")
	resume := command.Flags().Bool("resume", false, "Explicitly reuse compatible existing attempts")
	maxAge := command.Flags().Duration("reuse-max-age", 0, "Maximum age of a resumed attempt")
	command.RunE = func(command *cobra.Command, args []string) error {
		if *runnerPath == "" || *resultsPath == "" || (*resume && *maxAge <= 0) {
			return errors.New("runner and results are required, and resume requires a positive reuse-max-age")
		}
		document, err := contract(args[0])
		if err != nil {
			return err
		}
		plan, err := matrixPlanFor(document, args[1])
		if err != nil {
			return err
		}
		runner, err := execution.Load(*runnerPath)
		if err != nil {
			return err
		}
		return executeMatrix(command.Context(), document, plan, runner, *resultsPath, *resume, *maxAge)
	}
	return command
}

// executeMatrix serializes result writers and applies one overall time budget
// across the independently recorded attempts.
func executeMatrix(ctx context.Context, document protocol.Contract, plan protocol.Plan, runner execution.Runner,
	directory string, resume bool, maxAge time.Duration) (failure error) {
	if resume {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() {
			return errors.New("resume requires a trusted regular results directory")
		}
	} else if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("results directory could not be created exclusively")
	}
	lock := filepath.Join(directory, ".running")
	if err := os.Mkdir(lock, 0700); err != nil {
		return errors.New("results directory is locked")
	}
	defer func() {
		if err := os.Remove(lock); err != nil {
			failure = errors.Join(failure, errors.New("matrix results lock cleanup failed"))
		}
	}()
	digest, err := protocol.Digest(plan)
	if err != nil {
		return err
	}
	active, cancel := context.WithTimeout(ctx, time.Duration(plan.Budget.TotalMillis)*time.Millisecond)
	defer cancel()
	job := matrixExecution{document: document, plan: plan, runner: runner, digest: digest,
		directory: directory, resume: resume, maxAge: maxAge}
	executionErrors := false
	for _, cell := range plan.Cells {
		incomplete, err := job.runCell(active, cell)
		if err != nil {
			return err
		}
		executionErrors = executionErrors || incomplete
	}
	if executionErrors {
		return errors.New("matrix contains execution or evidence failures")
	}
	return nil
}

// matrixExecution holds a validated plan, runner and result directory for one matrix pass.
type matrixExecution struct {
	document  protocol.Contract
	plan      protocol.Plan
	runner    execution.Runner
	digest    string
	directory string
	resume    bool
	maxAge    time.Duration
}

// runCell runs each declared repetition in a separate result slot under the overall budget.
func (job matrixExecution) runCell(ctx context.Context, cell protocol.Cell) (bool, error) {
	artifact := slices.IndexFunc(job.plan.Artifacts, func(a protocol.Artifact) bool { return a.ID == cell.Artifact })
	input := slices.IndexFunc(job.plan.Inputs, func(a protocol.InputSet) bool { return a.ID == cell.Input })
	experiment := execution.Experiment{Contract: job.document, Plan: job.digest, Cell: cell,
		Artifact: job.plan.Artifacts[artifact], Input: job.plan.Inputs[input]}
	incomplete := false
	for i := 1; i <= job.plan.Budget.Attempts; i++ {
		if ctx.Err() != nil {
			return false, errors.New("matrix stopped before all attempts completed")
		}
		path := filepath.Join(job.directory, fmt.Sprintf("%s.%03d.json", cell.ID, i))
		failed, err := job.runAttempt(ctx, experiment, path)
		if err != nil {
			return false, err
		}
		incomplete = incomplete || failed
	}
	return incomplete, nil
}

// runAttempt gives each launch its own timeout within the matrix deadline.
// Timeouts and cancellations remain retryable without a persisted result slot.
func (job matrixExecution) runAttempt(ctx context.Context, experiment execution.Experiment, path string) (bool, error) {
	if _, err := os.Lstat(path); job.resume && !errors.Is(err, os.ErrNotExist) {
		return false, verifyReuse(job.document, job.plan, job.runner, experiment.Cell, job.digest, path, job.maxAge)
	}
	attempt, stop := context.WithTimeout(ctx, time.Duration(job.plan.Budget.TimeoutMillis)*time.Millisecond)
	defer stop()
	result, err := execution.Run(attempt, job.runner, experiment)
	if err != nil {
		return false, err
	}
	if result.Status == "timeout" || result.Status == "canceled" {
		return true, nil
	}
	if err := protocol.Write(path, result); err != nil {
		return false, err
	}
	return result.Status != "completed" && result.Status != "startupFailure", nil
}

// verifyReuse checks context, plan, slot and freshness, then passes the stored
// evidence through the same structural checks used by matrix verification.
func verifyReuse(contract protocol.Contract, plan protocol.Plan, runner execution.Runner, cell protocol.Cell,
	digest, path string, maxAge time.Duration) error {
	result, err := protocol.Load[protocol.Result](path, "experimentResult")
	if err != nil || result.Context != runner.Context || result.Plan != digest || result.Cell != cell.ID ||
		(result.Status != "completed" && result.Status != "startupFailure") {
		return errors.New("stored evidence is incompatible with the request")
	}
	recorded, err := time.Parse(time.RFC3339Nano, result.RecordedAt)
	now := time.Now()
	if err != nil || recorded.After(now.Add(time.Second)) || now.Sub(recorded) > maxAge {
		return errors.New("stored evidence is outside the configured freshness interval")
	}
	_, err = verify.ReportMatrix(contract, plan, []protocol.Result{result})
	return err
}
