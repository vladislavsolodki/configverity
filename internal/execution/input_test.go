package execution

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// Approval is specific to the destination and file copies are isolated between attempts.
func TestMaterializationRequiresTargetApprovalAndSeparatesAttempts(t *testing.T) {
	t.Setenv("CV_TEST_ALLOWED", "allowed")
	t.Setenv("CV_TEST_PRIVATE", "synthetic-private-canary")
	t.Setenv("CV_TEST_REMOVE", "remove")
	root := t.TempDir()
	prepared := filepath.Join(root, "overlay.txt")
	if err := os.WriteFile(prepared, []byte("fixture setting"), 0600); err != nil {
		t.Fatal(err)
	}
	runner := Runner{
		Environment: []string{"CV_TEST_ALLOWED", "CV_TEST_REMOVE"},
		Variables:   map[string]string{"protected": "CV_TEST_PRIVATE"},
		Files:       map[string]string{"overlay": prepared},
		VariableTargets: map[string][]string{
			"APPLICATION_TOKEN": {"protected"}, "CV_TEST_REMOVE": {},
		},
		FileTargets: map[string][]string{"config-override": {"overlay"}},
	}
	input := protocol.InputSet{ID: "one", Variables: map[string]string{"APPLICATION_TOKEN": "protected"},
		Unset: []string{"CV_TEST_REMOVE"}, Files: map[string]string{"config-override": "overlay"}}
	first, err := materialize(runner, input, t.TempDir())
	if err != nil || first["APPLICATION_TOKEN"] != "synthetic-private-canary" || first["CV_TEST_ALLOWED"] != "allowed" {
		t.Fatalf("allowed input did not materialize: %v", err)
	}
	if _, ok := first["CV_TEST_PRIVATE"]; ok {
		t.Fatal("inherited unrelated variable")
	}
	if _, ok := first["CV_TEST_REMOVE"]; ok {
		t.Fatal("explicitly removed variable survived")
	}
	second, err := materialize(runner, protocol.InputSet{ID: "two"}, t.TempDir())
	if err != nil || second["APPLICATION_TOKEN"] != "" || second["CONFIGVERITY_FILES"] == first["CONFIGVERITY_FILES"] {
		t.Fatalf("attempt state leaked: %v", err)
	}
	if _, err := materialize(runner, protocol.InputSet{ID: "hostile",
		Variables: map[string]string{"LD_PRELOAD": "protected"}}, t.TempDir()); err == nil {
		t.Fatal("injected a destination outside the runner grant")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(root, "symlink")
		if err := os.Symlink(prepared, link); err != nil {
			t.Fatal(err)
		}
		runner.Files["overlay"] = link
		if _, err := materialize(runner, input, t.TempDir()); err == nil {
			t.Fatal("followed a materialization symlink")
		}
	}
}
