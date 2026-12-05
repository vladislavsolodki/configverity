// Command configverity verifies selected effective configuration and application behavior.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/vladislavsolodki/configverity/internal/cli"
)

// main maps process signals to cancellation so the runner can clean up before exit.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx))
}
