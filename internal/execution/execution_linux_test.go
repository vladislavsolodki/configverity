package execution

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// The deadline covers the original process group even when the driver has
// started a child. Detached descendants fall outside this scenario.
func TestLinuxProcessDeadlineCleansSameGroupDescendants(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "survived")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, status := linuxProcess(ctx, os.Args[0], []string{"-test.run=^TestLaunchExecutionHelper$"},
		[]string{"CONFIGVERITY_TEST_HELPER=descendant", "CONFIGVERITY_TEST_MARKER=" + marker}, t.TempDir())
	if status != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("unexpected deadline outcome: %s", status)
	}
	time.Sleep(450 * time.Millisecond)
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("child survived expected cleanup: %v", err)
	}
}

// Cancellation and an output overrun exercise Linux process cleanup on a real subprocess.
func TestLinuxProcessCancellationAndOutputBound(t *testing.T) {
	for _, mode := range []string{"stdout", "stderr", "cancel"} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		expected := "infrastructureFailure"
		if mode == "cancel" {
			expected = "canceled"
			timer := time.AfterFunc(100*time.Millisecond, cancel)
			defer timer.Stop()
		}
		_, status := linuxProcess(ctx, os.Args[0], []string{"-test.run=^TestLaunchExecutionHelper$"},
			[]string{"CONFIGVERITY_TEST_HELPER=" + mode}, t.TempDir())
		cancel()
		if status != expected {
			t.Errorf("%s returned %s, expected %s", mode, status, expected)
		}
	}
}

// TestLaunchExecutionHelper is the subprocess entry point used to exercise real Linux execution and cleanup.
func TestLaunchExecutionHelper(t *testing.T) {
	switch os.Getenv("CONFIGVERITY_TEST_HELPER") {
	case "descendant":
		child := exec.Command(os.Args[0], "-test.run=^TestLaunchExecutionHelper$")
		child.Env = []string{"CONFIGVERITY_TEST_HELPER=mark", "CONFIGVERITY_TEST_MARKER=" + os.Getenv("CONFIGVERITY_TEST_MARKER")}
		if err := child.Run(); err != nil {
			os.Exit(5)
		}
	case "mark":
		time.Sleep(400 * time.Millisecond)
		if err := os.WriteFile(os.Getenv("CONFIGVERITY_TEST_MARKER"), []byte("unexpected"), 0600); err != nil {
			os.Exit(5)
		}
	case "stdout", "stderr":
		out := os.Stdout
		if os.Getenv("CONFIGVERITY_TEST_HELPER") == "stderr" {
			out = os.Stderr
		}
		if _, err := out.WriteString(strings.Repeat("x", outputLimit+1)); err != nil {
			os.Exit(5)
		}
	case "cancel":
		time.Sleep(2 * time.Second)
	case "consistent", "stale", "symlink", "cleanup":
		mode := os.Getenv("CONFIGVERITY_TEST_HELPER")
		destination := os.Getenv("CONFIGVERITY_RESULT")
		evidence := protocol.BehavioralResult{Header: protocol.Document("behavioralResult"),
			Experiment: os.Getenv("CONFIGVERITY_EXPERIMENT"), Attempt: os.Getenv("CONFIGVERITY_ATTEMPT"),
			Assertions: []protocol.Assertion{{ID: "target", Outcome: "pass"}}}
		if mode == "stale" {
			evidence.Attempt = "old-attempt"
		}
		data, err := json.Marshal(evidence)
		if err != nil {
			os.Exit(5)
		}
		write := destination
		if mode == "symlink" {
			write = destination + ".source"
		}
		if err := os.WriteFile(write, data, 0600); err != nil {
			os.Exit(5)
		}
		if mode == "symlink" {
			if err := os.Symlink(write, destination); err != nil {
				os.Exit(5)
			}
		}
		if mode == "cleanup" {
			directory := filepath.Join(filepath.Dir(destination), "blocked")
			if os.Mkdir(directory, 0700) != nil ||
				os.WriteFile(filepath.Join(directory, "fixture"), []byte("fixture"), 0600) != nil ||
				os.Chmod(directory, 0) != nil {
				os.Exit(5)
			}
		}
	}
}

// An attempt cannot consume an older snapshot or a link to another location as its own evidence.
func TestRunnerRejectsStaleAndSymlinkEvidence(t *testing.T) {
	for _, mode := range []string{"stale", "symlink", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "cleanup" && os.Geteuid() == 0 {
				t.Skip("unprivileged permissions are required")
			}
			runner, experiment := testExperiment(t, mode)
			result, err := Run(context.Background(), runner, experiment)
			want := "invalidEvidence"
			if mode == "cleanup" {
				want = "infrastructureFailure"
				restoreBlockedDirectories(t, runner.TempRoot)
			}
			if err != nil || result.Status != want || len(result.Assertions) != 0 {
				t.Fatalf("unexpected evidence status: %v %v", result.Status, err)
			}
		})
	}
}

// restoreBlockedDirectories restores fixture permissions so the test owner can remove its workspace.
func restoreBlockedDirectories(t *testing.T, tempRoot string) {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(tempRoot, "configverity-attempt-*", "blocked"))
	for _, path := range paths {
		if err := os.Chmod(path, 0700); err != nil {
			t.Error(err)
		}
	}
}

// Concurrent trusted launches must retain independent attempt identity and evidence directories.
func TestConcurrentRunnerAttemptsKeepResultsSeparate(t *testing.T) {
	runner, experiment := testExperiment(t, "consistent")
	results := make(chan protocol.Result, 3)
	var workers sync.WaitGroup
	for range 3 {
		workers.Go(func() {
			result, err := Run(context.Background(), runner, experiment)
			if err != nil {
				t.Error(err)
			}
			results <- result
		})
	}
	workers.Wait()
	close(results)
	attempts := map[string]bool{}
	for result := range results {
		if attempts[result.Attempt] || result.Status != "completed" || len(result.Assertions) != 1 {
			t.Errorf("unexpected attempt result: %#v", result)
		}
		attempts[result.Attempt] = true
	}
	entries, err := os.ReadDir(runner.TempRoot)
	if err != nil || len(entries) != 0 {
		t.Errorf("attempt artifacts survived local cleanup: %v", err)
	}
}

// testExperiment supplies a controlled artifact and input for Linux adapter cases.
func testExperiment(t *testing.T, mode string) (Runner, Experiment) {
	t.Helper()
	t.Setenv("CONFIGVERITY_TEST_HELPER", mode)
	artifact := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(artifact, []byte("fixture artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	runner := Runner{Executable: os.Args[0], Arguments: []string{"-test.run=^TestLaunchExecutionHelper$"},
		TempRoot: t.TempDir(), Context: "fixture", Environment: []string{"CONFIGVERITY_TEST_HELPER"},
		Artifacts: map[string]string{"app": artifact}}
	experiment := Experiment{Contract: protocol.Contract{Assertions: []protocol.AssertionSpec{{ID: "target", Source: "structured", Required: true}}},
		Plan: "fixture", Cell: protocol.Cell{ID: "app.baseline"}, Artifact: protocol.Artifact{ID: "app", Release: "previous"},
		Input: protocol.InputSet{ID: "baseline"}}
	return runner, experiment
}

// Supported JUnit results provide case status while unsafe inputs cannot supply behavioral evidence.
func TestJUnitEvidenceAndUnsafeInput(t *testing.T) {
	data := []byte(`<testsuites><testsuite><testcase classname="a" name="pass"/>
		<testcase classname="a" name="error"><error>private</error></testcase>
		<testcase classname="a" name="skip"><skipped/></testcase></testsuite></testsuites>`)
	outcomes, err := junit(data)
	if err != nil || outcomes["a#pass"] != "pass" || outcomes["a#error"] != "error" || outcomes["a#skip"] != "skipped" {
		t.Fatalf("invalid JUnit outcomes: %v %v", outcomes, err)
	}
	for _, invalid := range []string{
		`<!DOCTYPE testsuite><testsuite/>`,
		`<testsuite><testcase classname="a" name="b"/><testcase classname="a" name="b"/></testsuite>`,
		`<testsuite><testcase name="b"><failure/><skipped/></testcase></testsuite>`,
		`<testsuite><testcase name="b"/></testsuite><testsuite/>`,
	} {
		if _, err := junit([]byte(invalid)); err == nil {
			t.Errorf("accepted invalid test document %s", invalid)
		}
	}
}
