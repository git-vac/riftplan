package review

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

const bucket = "arn:aws:s3:::example-billing-ledger"
const daily = bucket + "/daily-reports/*"
const archive = bucket + "/archived-invoices/*"
const role = "billing-exporter"

func TestFirstReviews(t *testing.T) {
	first := statement("s3:GetObject", daily)
	second := statement("s3:GetObject", archive)
	for _, tt := range []struct {
		name, before, after, change, intent string
		exit                                int
		wantAdded, wantRemoved              string
	}{
		{"widening", policy(first), policy(first, second), "widened", "outside_approved", 1, archive, ""},
		{"narrowing", policy(first, second), policy(first), "narrowed", "not_applicable", 0, "", archive},
		{"equivalent", policy(first, second), "\n" + policy(second, first) + "\t", "unchanged", "not_applicable", 0, "", ""},
		{"within inventory", policy(second), policy(first, second), "widened", "within_approved", 0, daily, ""},
		{"both directions", policy(first), policy(second), "widened_and_narrowed", "outside_approved", 1, archive, daily},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := Analyze(plan(update(tt.before, tt.after)), example(t, "workloads.json"))
			got := report.Reviews[0]
			if report.Status != "complete" || report.ExitCode() != tt.exit || got.PolicyChange != tt.change || got.Intent != tt.intent {
				t.Fatalf("unexpected report: %+v", report)
			}
			checkDelta(t, got.Added, tt.wantAdded)
			checkDelta(t, got.Removed, tt.wantRemoved)
			if got.Inventory.Ref != "inventory#/workloads/0" || got.Before.Statements[0].Pointer != "#/Statement/0" {
				t.Fatalf("missing evidence: %+v", got)
			}
		})
	}
}

func TestPrefixDifferenceAndIntent(t *testing.T) {
	broad := bucket + "/reports/*"
	detail := bucket + "/reports/daily/*"
	object := bucket + "/reports/daily/2026.csv"
	similar := bucket + "/reports-old/*"
	before := policy(statement("s3:GetObject", detail), statement("s3:GetObject", object))
	after := policy(statement("s3:GetObject", broad), statement("s3:GetObject", similar))
	approved := inventory(role, []Permission{{"s3:GetObject", bucket + "/reports/monthly/*"}})
	result := Analyze(plan(update(before, after)), approved).Reviews[0]
	if len(result.Added) != 2 || len(result.OutsideApproved) != 2 || len(result.Removed) != 0 {
		t.Fatalf("wrong delta: %+v", result)
	}
	if !reflect.DeepEqual(result.Added[1], ScopeDelta{Permission{"s3:GetObject", broad}, []string{detail}}) {
		t.Fatalf("wrong prior exclusions: %+v", result.Added)
	}
	if !reflect.DeepEqual(result.OutsideApproved[1].Except, []string{detail, bucket + "/reports/monthly/*"}) {
		t.Fatalf("wrong intent exclusions: %+v", result.OutsideApproved)
	}
	if result.OutsideApproved[0].Resource != similar || len(result.OutsideApproved[0].Except) != 0 {
		t.Fatalf("similar prefix incorrectly matched: %+v", result.OutsideApproved)
	}
	// Removing a redundant exact key from a prefix policy changes no permissions.
	redundant := Analyze(plan(update(before, policy(statement("s3:GetObject", detail)))), approved)
	if redundant.Reviews[0].PolicyChange != "unchanged" {
		t.Fatalf("redundant scope changed permission set: %+v", redundant)
	}
}

func TestBucketAndObjectResources(t *testing.T) {
	first := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["` + daily + `","` + bucket + `"]}}`
	second := policy(statement("S3:LISTBUCKET", bucket), statement("s3:getobject", daily))
	report := Analyze(plan(update(first, second)), inventory(role, []Permission{}))
	if report.ExitCode() != 0 || report.Reviews[0].PolicyChange != "unchanged" {
		t.Fatalf("bucket and object actions were not compared correctly: %+v", report)
	}
}

func TestUnsupportedPolicyConstructs(t *testing.T) {
	for _, tt := range []struct{ field, statement string }{
		{"/Effect", strings.Replace(statement("s3:GetObject", daily), "Allow", "Deny", 1)},
		{"/Condition", strings.TrimSuffix(statement("s3:GetObject", daily), "}") + `,"Condition":{"StringLike":{"aws:PrincipalTag/team":"billing"}}}`},
		{"/NotAction", strings.Replace(statement("s3:GetObject", daily), "Action", "NotAction", 1)},
		{"/Action", statement("s3:Get*", daily)},
		{"/Resource", statement("s3:GetObject", "*")},
		{"/Resource", statement("s3:GetObject", bucket+"/daily-reports*")},
		{"/Resource", statement("s3:GetObject", bucket+"/daily/?/report")},
		{"/Resource", statement("s3:GetObject", bucket+"/${aws:username}/*")},
		{"/Resource", statement("s3:ListBucket", daily)},
		{"/Resource", statement("s3:GetObject", bucket)},
	} {
		t.Run(tt.statement, func(t *testing.T) {
			change := update(policy(statement("s3:GetObject", daily)), policy(statement("s3:GetObject", archive), tt.statement))
			report := Analyze(plan(change), example(t, "workloads.json"))
			result := report.Reviews[0]
			if report.ExitCode() != 2 || result.PolicyChange != "unknown" || report.OutsideApproved ||
				result.Issues[0].Ref != "plan#/resource_changes/0/change/after/policy#/Statement/1"+tt.field {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestPlanStates(t *testing.T) {
	known := policy(statement("s3:GetObject", daily))
	for _, tt := range []struct {
		name   string
		edit   func(map[string]any)
		before string
		after  string
		change string
		exit   int
	}{
		{"missing policy", func(c map[string]any) { delete(c["after"].(map[string]any), "policy") }, "known", "missing", "unknown", 2},
		{"null policy", func(c map[string]any) { c["after"].(map[string]any)["policy"] = nil }, "known", "null", "unknown", 2},
		{"empty statement array", func(c map[string]any) { c["after"].(map[string]any)["policy"] = policy() }, "known", "empty", "narrowed", 0},
		{"empty policy string", func(c map[string]any) { c["after"].(map[string]any)["policy"] = "" }, "known", "unsupported", "unknown", 2},
		{"delete", func(c map[string]any) { c["actions"] = []string{"delete"}; c["after"] = nil }, "known", "absent", "narrowed", 0},
		{"create", func(c map[string]any) { c["actions"] = []string{"create"}; c["before"] = nil }, "absent", "known", "widened", 0},
		{"no op", func(c map[string]any) { c["actions"] = []string{"no-op"} }, "known", "known", "unchanged", 0},
		{"missing snapshot", func(c map[string]any) { delete(c, "after") }, "known", "missing", "unknown", 2},
		{"unknown attribute", func(c map[string]any) { c["after_unknown"] = map[string]bool{"policy": true} }, "known", "unknown", "unknown", 2},
		{"unknown whole snapshot", func(c map[string]any) { c["after_unknown"] = true; delete(c, "after") }, "known", "unknown", "unknown", 2},
		{"sensitive", func(c map[string]any) { c["before_sensitive"] = map[string]bool{"policy": true} }, "sensitive", "known", "unknown", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			change := update(known, known)
			tt.edit(change["change"].(map[string]any))
			report := Analyze(plan(change), example(t, "workloads.json"))
			got := report.Reviews[0]
			if got.Before.PolicyState != tt.before || got.After.PolicyState != tt.after || got.PolicyChange != tt.change || report.ExitCode() != tt.exit {
				t.Fatalf("unexpected state: %+v", report)
			}
		})
	}
}

func TestOwnershipCoverageAndMixedResults(t *testing.T) {
	report := Analyze(example(t, "mixed.plan.json"), example(t, "workloads.json"))
	if report.ExitCode() != 2 || !report.OutsideApproved || report.Reviews[0].Intent != "outside_approved" ||
		report.Reviews[1].PolicyChange != "unknown" || report.Reviews[1].Issues[0].Ref != "plan#/resource_changes/1/change/after_unknown" {
		t.Fatalf("mixed review lost findings: %+v", report)
	}
	change := update(policy(), policy(statement("s3:GetObject", archive)))
	for _, inventoryData := range [][]byte{
		[]byte(`{"workloads":[]}`),
		marshal(map[string]any{"workloads": []inventoryEntry{{Workload: "first", Role: role, Approved: []Permission{}}, {Workload: "second", Role: role, Approved: []Permission{}}}}),
	} {
		report = Analyze(plan(change), inventoryData)
		result := report.Reviews[0]
		if report.ExitCode() != 2 || result.Coverage != "policy_delta" || result.Intent != "unknown" || result.PolicyChange != "widened" {
			t.Fatalf("missing or ambiguous role blocked supported delta: %+v", report)
		}
	}
	unrelated := map[string]any{"address": "aws_s3_bucket.ledger", "mode": "managed", "type": "aws_s3_bucket", "change": map[string]any{"actions": []string{"create"}, "after_unknown": true}}
	report = Analyze(plan(change, unrelated), example(t, "workloads.json"))
	if report.ExitCode() != 1 || len(report.OutsideCoverage) != 1 || report.OutsideCoverage[0].Address != "aws_s3_bucket.ledger" {
		t.Fatalf("unrelated resource incorrectly affected supported finding: %+v", report)
	}
}

func TestRoleReplacement(t *testing.T) {
	change := update(policy(statement("s3:GetObject", daily)), policy(statement("s3:GetObject", daily)))
	nested := change["change"].(map[string]any)
	nested["actions"] = []string{"delete", "create"}
	nested["after"].(map[string]any)["role"] = "new-billing-exporter"
	entries := []inventoryEntry{
		{Workload: "old exporter", Role: role, Approved: []Permission{}},
		{Workload: "new exporter", Role: "new-billing-exporter", Approved: []Permission{{"s3:GetObject", daily}}},
	}
	report := Analyze(plan(change), marshal(map[string]any{"workloads": entries}))
	if report.ExitCode() != 0 || len(report.Reviews) != 2 || report.Reviews[0].PolicyChange != "narrowed" ||
		report.Reviews[1].Intent != "within_approved" || report.Reviews[1].PolicyChange != "widened" {
		t.Fatalf("unchanged policy text on a new role needs two decisions: %+v", report)
	}
}

func TestIncompletePlanAndRedaction(t *testing.T) {
	for _, input := range []string{
		`{"format_version":"1.2","planned_values":{},"complete":false}`,
		`{"format_version":"1.2","planned_values":{},"deferred_changes":[{}]}`,
	} {
		report := Analyze([]byte(input), example(t, "workloads.json"))
		if report.Status != "incomplete" || report.ExitCode() != 2 {
			t.Fatalf("incomplete plan reported as clean: %+v", report)
		}
	}
	change := update(policy(statement("s3:GetObject", daily)), policy(statement("s3:GetObject", daily)))
	nested := change["change"].(map[string]any)
	nested["after_sensitive"] = map[string]bool{"policy": true, "role": true}
	nested["unrelated"] = "secret-marker"
	report := Analyze(plan(change), example(t, "workloads.json"))
	for _, format := range []string{"markdown", "json"} {
		var output strings.Builder
		if err := Render(&output, format, report); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(output.String(), daily) || strings.Contains(output.String(), "secret-marker") ||
			strings.Contains(output.String(), role) || report.ExitCode() != 2 {
			t.Fatalf("unexpected redaction in %s:\n%s", format, &output)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	for _, data := range []string{
		`{"format_version":"1.0", "resource_changes": [`,
		`{"format_version":"2.0", "resource_changes":[]}`,
		`{"format_version":"1.0", "values":{}}`,
		`{"format_version":"1.0", "resource_changes":null}`,
		`{"format_version":"1.0", "resource_changes":[null]}`,
		`{"format_version":"1.0", "resource_changes":[], "resource_changes":[]}`,
		`{"format_version":"1.0", "resource_changes":[], "errored":true}`,
	} {
		report := Analyze([]byte(data), example(t, "workloads.json"))
		if report.Status != "invalid" || report.ExitCode() != 2 {
			t.Fatalf("invalid input accepted: %s", data)
		}
	}
	report := Analyze([]byte(`{"format_version":"1.0","planned_values":{}}`), []byte(`{"workloads":[],"typo":[]}`))
	if report.Status != "invalid" {
		t.Fatal("invalid inventory accepted")
	}
}

func example(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkDelta(t *testing.T, delta []ScopeDelta, want string) {
	t.Helper()
	if want == "" && len(delta) == 0 || want != "" && len(delta) == 1 && delta[0].Resource == want {
		return
	}
	t.Fatalf("deltas %+v, want %q", delta, want)
}

func statement(action, arn string) string {
	return `{"Effect":"Allow","Action":"` + action + `","Resource":"` + arn + `"}`
}

func policy(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
}

func update(before, after string) map[string]any {
	return map[string]any{
		"address": "aws_iam_role_policy.example", "mode": "managed", "type": "aws_iam_role_policy",
		"change": map[string]any{
			"actions": []string{"update"},
			"before":  map[string]any{"role": role, "policy": before},
			"after":   map[string]any{"role": role, "policy": after},
		},
	}
}

func marshal(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}

func plan(changes ...map[string]any) []byte {
	return marshal(map[string]any{"format_version": "1.2", "resource_changes": changes})
}

func inventory(name string, permissions []Permission) []byte {
	return marshal(map[string]any{"workloads": []inventoryEntry{{Workload: "billing exporter", Role: name, Approved: permissions}}})
}
