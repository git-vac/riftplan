package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/git-vac/riftplan/internal/review"
)

func TestBinaryReview(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "riftplan")
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		binary += ".exe"
		goTool += ".exe"
	}
	if data, err := exec.Command(goTool, "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, data)
	}
	examples := filepath.Join("..", "..", "examples")
	inventory := filepath.Join(examples, "workloads.json")
	invalid := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(invalid, []byte(`{"resource_changes":`), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"format_version":"1.0","planned_values":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path, format, status, text string
		exit                             int
		outside                          bool
	}{
		{"markdown", filepath.Join(examples, "widening.plan.json"), "markdown", "", "billing exporter’s inline identity policy would newly allow `s3:GetObject`", 1, true},
		{"json", filepath.Join(examples, "widening.plan.json"), "json", "complete", "archived-invoices/*", 1, true},
		{"mixed", filepath.Join(examples, "mixed.plan.json"), "json", "incomplete", "policy is unknown at plan time", 2, true},
		{"malformed", invalid, "json", "invalid", "invalid JSON", 2, false},
		{"clean", empty, "json", "complete", "", 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(binary, "review", "--plan", tt.path, "--inventory", inventory, "--format", tt.format)
			data, err := cmd.Output()
			exit := 0
			if err != nil {
				var exitError *exec.ExitError
				if !errors.As(err, &exitError) {
					t.Fatal(err)
				}
				exit = exitError.ExitCode()
				if len(exitError.Stderr) != 0 {
					t.Fatalf("unexpected stderr: %s", exitError.Stderr)
				}
			}
			if exit != tt.exit || !strings.Contains(string(data), tt.text) {
				t.Fatalf("exit %d, want %d with %q:\n%s", exit, tt.exit, tt.text, data)
			}
			if tt.format == "json" {
				var report review.Report
				if json.Unmarshal(data, &report) != nil || report.SchemaVersion != 1 || report.Status != tt.status || report.OutsideApproved != tt.outside {
					t.Fatalf("unexpected machine report:\n%s", data)
				}
			}
		})
	}
}
