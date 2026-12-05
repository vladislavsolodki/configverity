package cli

import (
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// importCommand converts permitted Actuator evidence offline using a separate import authorization.
func importCommand() *cobra.Command {
	root := &cobra.Command{Use: "import", Short: "Import selected evidence for offline analysis"}
	command := &cobra.Command{Use: "actuator CAPTURE-PLAN AUTHORIZATION DIAGNOSTIC", Short: "Project safe observations from an Actuator response", Args: cobra.ExactArgs(3)}
	endpoint := command.Flags().String("endpoint", "env", "Diagnostic endpoint: env or configprops")
	clock := command.Flags().String("captured-at", "", "Explicit RFC3339 diagnostic capture timestamp")
	output := outputFlag(command)
	command.RunE = func(_ *cobra.Command, args []string) error {
		at, err := time.Parse(time.RFC3339Nano, *clock)
		if err != nil {
			return errors.New("import requires a valid explicit capture timestamp")
		}
		plan, err := protocol.Load[protocol.CapturePlan](args[0], "capturePlan")
		if err != nil {
			return err
		}
		authorization, err := protocol.Load[protocol.CaptureAuthorization](args[1], "captureAuthorization")
		if err != nil {
			return err
		}
		data, err := protocol.ReadFile(args[2])
		if err != nil {
			return err
		}
		snapshot, err := protocol.ImportActuator(plan, authorization, *endpoint, data, at)
		if err != nil {
			return err
		}
		return protocol.Write(*output, snapshot)
	}
	root.AddCommand(command)
	return root
}
