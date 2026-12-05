package cli

import (
	"context"
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/execution"
	"github.com/vladislavsolodki/configverity/internal/isolation"
	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// isolationRequest decodes a bounded request before validation against the selected contract.
func isolationRequest(path string) (isolation.Request, error) {
	return protocol.Load[isolation.Request](path, "isolationRequest")
}

// isolateCommand authorizes bounded experiments with a separate runner and optional compatible checkpoints.
func isolateCommand() *cobra.Command {
	command := &cobra.Command{Use: "isolate CONTRACT REQUEST", Short: "Isolate the changes associated with a named failure", Args: cobra.ExactArgs(2)}
	runnerPath := command.Flags().String("runner", "", "Trusted local runner definition")
	progressPath := command.Flags().String("progress", "", "Dedicated directory for isolation checkpoints")
	resume := command.Flags().Bool("resume", false, "Explicitly reuse compatible existing isolation checkpoints")
	maxAge := command.Flags().Duration("reuse-max-age", 0, "Maximum age of a resumed checkpoint")
	output := outputFlag(command)
	command.RunE = func(command *cobra.Command, args []string) error {
		document, err := contract(args[0])
		if err != nil {
			return err
		}
		request, err := isolationRequest(args[1])
		if err != nil {
			return err
		}
		if err := isolation.Validate(document, request); err != nil {
			return err
		}
		runner, err := execution.Load(*runnerPath)
		if err != nil {
			return err
		}
		progress, err := openIsolationProgress(*progressPath, document, request, runner.Context, *resume, *maxAge)
		if err != nil {
			return err
		}
		return runIsolation(command.Context(), document, request, runner, progress, *output)
	}
	return command
}

// openIsolationProgress checks the resume prerequisites before opening a checkpoint directory.
func openIsolationProgress(path string, document protocol.Contract, request isolation.Request, runnerContext string,
	resume bool, maxAge time.Duration) (*isolation.Progress, error) {
	if resume && (path == "" || maxAge <= 0) {
		return nil, errors.New("resume requires a progress directory and positive reuse-max-age")
	}
	if path == "" {
		return nil, nil
	}
	return isolation.OpenProgress(path, document, request, runnerContext, resume, maxAge)
}

// runIsolation releases the checkpoint lock before publishing the report and its exit status.
func runIsolation(ctx context.Context, document protocol.Contract, request isolation.Request, runner execution.Runner,
	progress *isolation.Progress, output string) error {
	report, err := isolation.Run(ctx, document, runner, request, progress)
	if progress != nil {
		err = errors.Join(err, progress.Close())
	}
	if err != nil {
		return err
	}
	if err := protocol.Write(output, report); err != nil {
		return err
	}
	if report.Outcome == "execution_error" || report.Outcome == "inconclusive" {
		return resultStatus{code: 2}
	}
	return nil
}

// bundleCommand creates or validates integrity-checked evidence without executing a bundled input.
func bundleCommand() *cobra.Command {
	root := &cobra.Command{Use: "bundle", Short: "Create or validate a sanitized regression bundle"}
	root.AddCommand(&cobra.Command{
		Use: "create CONTRACT REQUEST ISOLATION-REPORT DIRECTORY", Short: "Create a bundle from confirmed isolation evidence", Args: cobra.ExactArgs(4),
		RunE: func(_ *cobra.Command, args []string) error {
			document, err := contract(args[0])
			if err != nil {
				return err
			}
			request, err := isolationRequest(args[1])
			if err != nil {
				return err
			}
			report, err := protocol.Load[isolation.Report](args[2], "isolationReport")
			if err != nil {
				return err
			}
			return isolation.CreateBundle(args[3], isolation.Bundle{Contract: document, Request: request, Report: report})
		},
	})
	root.AddCommand(&cobra.Command{
		Use: "validate DIRECTORY", Short: "Validate a bundle offline", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			_, err := isolation.ReadBundle(args[0])
			return err
		},
	})
	return root
}

// replayCommand validates a bundle before a separate local runner can execute the selected reproducer.
func replayCommand() *cobra.Command {
	command := &cobra.Command{Use: "replay BUNDLE", Short: "Reproduce the target failure with a trusted runner", Args: cobra.ExactArgs(1)}
	runnerPath := command.Flags().String("runner", "", "Trusted local runner definition")
	artifact := command.Flags().String("artifact", "", "Explicit replacement artifact identity")
	release := command.Flags().String("release", "", "Release of the replacement artifact")
	digest := command.Flags().String("artifact-digest", "", "Optional verified replacement artifact SHA-256 identity")
	output := outputFlag(command)
	command.RunE = func(command *cobra.Command, args []string) error {
		if (*artifact == "") != (*release == "") || (*digest != "" && *artifact == "") {
			return errors.New("replacement artifact and release must be supplied together")
		}
		bundle, err := isolation.ReadBundle(args[0])
		if err != nil {
			return err
		}
		runner, err := execution.Load(*runnerPath)
		if err != nil {
			return err
		}
		var replacement *protocol.Artifact
		if *artifact != "" {
			replacement = &protocol.Artifact{ID: *artifact, Release: *release, Digest: *digest}
		}
		report, err := isolation.Replay(command.Context(), bundle, runner, replacement)
		if err != nil {
			return err
		}
		return emitReplay(*output, report)
	}
	return command
}

// emitReplay writes the report and distinguishes reproduction, another outcome, and incomplete execution by status.
func emitReplay(output string, report isolation.ReplayReport) error {
	if err := protocol.Write(output, report); err != nil {
		return err
	}
	switch report.Outcome {
	case "reproduced":
		return nil
	case "not_reproduced", "different_failure":
		return resultStatus{code: 1}
	default:
		return resultStatus{code: 2}
	}
}
