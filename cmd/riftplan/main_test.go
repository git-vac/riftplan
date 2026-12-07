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
	equivalent := equivalentAttachmentPlan(t, filepath.Join(examples, "attachment.plan.json"))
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
		{"attachment markdown", filepath.Join(examples, "attachment.plan.json"), "markdown", "", "billing exporter would newly gain `s3:GetObject`", 1, true},
		{"attachment JSON", filepath.Join(examples, "attachment.plan.json"), "json", "complete", "plan#/resource_changes/0/change/after/policy", 1, true},
		{"attachment unknown", filepath.Join(examples, "attachment-unknown.plan.json"), "json", "incomplete", "policy_arn is unknown at plan time", 2, false},
		{"attachment equivalence", equivalent, "markdown", "", "No semantic change in the supported managed-policy allowances", 0, false},
		{"GitHub trust widening", filepath.Join(examples, "trust-broader.plan.json"), "markdown", "", "Newly trusted GitHub identity outside approved intent", 1, true},
		{"GitHub trust approved", filepath.Join(examples, "trust-approved.plan.json"), "json", "complete", "within_approved", 0, false},
		{"GitHub trust unknown", filepath.Join(examples, "trust-unknown.plan.json"), "json", "incomplete", "assume_role_policy is unknown at plan time", 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inputInventory := inventory
			if strings.HasPrefix(tt.name, "GitHub trust") {
				inputInventory = filepath.Join(examples, "trust-workloads.json")
			}
			cmd := exec.Command(binary, "review", "--plan", tt.path, "--inventory", inputInventory, "--format", tt.format)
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

func equivalentAttachmentPlan(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		Version string `json:"format_version"`
		Changes []struct {
			Address string         `json:"address"`
			Type    string         `json:"type"`
			Mode    string         `json:"mode"`
			Change  map[string]any `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(data, &plan); err != nil {
		t.Fatal(err)
	}
	for _, resource := range plan.Changes {
		after := resource.Change["after"].(map[string]any)
		switch resource.Type {
		case "aws_iam_policy":
			resource.Change["actions"] = []string{"update"}
			after["policy"] = "\n   " + after["policy"].(string) + "\n"
		case "aws_iam_role_policy_attachment":
			resource.Change["actions"] = []string{"no-op"}
			resource.Change["before"] = after
		}
	}
	data, err = json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "equivalent.json")
	if err := os.WriteFile(output, data, 0600); err != nil {
		t.Fatal(err)
	}
	return output
}
