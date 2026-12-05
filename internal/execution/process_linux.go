package execution

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// outputLimit bounds discarded subprocess output before the runner cancels the attempt.
const outputLimit = 1 << 20

// boundedOutput discards process output while counting bytes and canceling on overflow.
type boundedOutput struct {
	count  atomic.Int64
	cancel context.CancelFunc
}

// Write consumes output without storing its contents.
func (output *boundedOutput) Write(value []byte) (int, error) {
	if output.count.Add(int64(len(value))) > outputLimit {
		output.cancel()
		return 0, io.ErrShortWrite
	}
	return len(value), nil
}

// init installs the Linux implementation of the process boundary.
func init() {
	runProcess = linuxProcess
}

// linuxProcess owns a dedicated process group and attempts group cleanup both on
// cancellation and at process exit. It cannot contain descendants that leave the group.
func linuxProcess(ctx context.Context, executable string, arguments []string, environment []string, directory string) (int, string) {
	active, cancel := context.WithCancel(ctx)
	defer cancel()
	stdout, stderr := boundedOutput{cancel: cancel}, boundedOutput{cancel: cancel}
	command := exec.CommandContext(active, executable, arguments...)
	command.Env, command.Dir = environment, directory
	command.Stdout, command.Stderr = &stdout, &stderr
	pidfd := -1
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, PidFD: &pidfd}
	command.WaitDelay = time.Second
	var stopped sync.Once
	var groupError error
	terminate := func() error {
		stopped.Do(func() { groupError = killGroup(command.Process.Pid) })
		return groupError
	}
	command.Cancel = terminate
	if err := command.Start(); err != nil {
		return -1, "infrastructureFailure"
	}
	exited := awaitProcess(active, pidfd)
	cleanup := terminate()
	if pidfd >= 0 {
		cleanup = errors.Join(cleanup, unix.Close(pidfd))
	}
	if !exited {
		go func() { _ = command.Wait() }()
		return -1, "infrastructureFailure"
	}
	err := command.Wait()
	if ctx.Err() == context.DeadlineExceeded {
		return -1, "timeout"
	}
	if ctx.Err() == context.Canceled {
		return -1, "canceled"
	}
	if stdout.count.Load() > outputLimit || stderr.count.Load() > outputLimit || cleanup != nil || errors.Is(err, exec.ErrWaitDelay) {
		return -1, "infrastructureFailure"
	}
	if err == nil {
		return 0, "completed"
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() >= 0 {
		return status.ExitCode(), "completed"
	}
	return -1, "infrastructureFailure"
}

// awaitProcess observes the leader without reaping it, preserving the process-group identity for cleanup.
func awaitProcess(ctx context.Context, pidfd int) bool {
	if pidfd < 0 {
		return false
	}
	pollfd := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	var grace time.Time
	for {
		n, err := unix.Poll(pollfd, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return false
		}
		if n > 0 {
			return pollfd[0].Revents&unix.POLLIN != 0
		}
		if ctx.Err() != nil {
			if grace.IsZero() {
				grace = time.Now().Add(2 * time.Second)
			} else if time.Now().After(grace) {
				return false
			}
		}
	}
}

// killGroup cleans up processes in the attempt's group, including descendants left after the leader exits.
func killGroup(process int) error {
	err := syscall.Kill(-process, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}
