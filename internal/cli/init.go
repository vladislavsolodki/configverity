package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"
)

// initialContract demonstrates one behavior-only check and supplies no release policy.
const initialContract = `kind: contract
schemaVersion: 1
application: example
environment: test
mode: behavior-only
assertions:
  - id: existing-test
    source: exit
    required: true
    exit: 0
matrix:
  artifacts:
    - id: candidate
  inputs:
    - id: baseline
  budget:
    attempts: 1
    maxExperiments: 1
    timeoutMillis: 10000
    totalMillis: 10000
`

// initialRunner is a separate Linux smoke-test grant with no private input references.
const initialRunner = `kind: trustedRunner
schemaVersion: 1
context: local-test
executable: %s
arguments: []
artifacts:
  candidate: %s
`

// initCommand writes editable starter documents without launching their runner.
func initCommand() *cobra.Command {
	return &cobra.Command{Use: "init", Short: "Write starter contract and runner files in the current directory", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if err := writeStarterFiles(); err != nil {
				return err
			}
			_, err := fmt.Fprintln(command.OutOrStdout(), "Created configverity.yml and runner.yml. Replace the example paths with your artifact and existing test. Review runner.yml before passing it to --runner.")
			return err
		}}
}

// writeStarterFiles preserves existing documents and rolls back a partial creation.
func writeStarterFiles() error {
	contract, err := os.OpenFile("configverity.yml", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	runner, err := os.OpenFile("runner.yml", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.Join(err, contract.Close(), os.Remove(contract.Name()))
	}
	_, contractErr := contract.WriteString(initialContract)
	truePath := "/bin/true"
	if resolved, err := filepath.EvalSymlinks(truePath); err == nil {
		truePath = resolved
	}
	quotedPath := strconv.Quote(truePath)
	_, runnerErr := fmt.Fprintf(runner, initialRunner, quotedPath, quotedPath)
	if err := errors.Join(contractErr, runnerErr, contract.Close(), runner.Close()); err != nil {
		return errors.Join(err, os.Remove(contract.Name()), os.Remove(runner.Name()))
	}
	return nil
}
