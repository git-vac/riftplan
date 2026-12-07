package review

import (
	"strings"
	"testing"
)

const archiveARN = "arn:aws:iam::123456789012:policy/billing/archive"
const dailyARN = "arn:aws:iam::123456789012:policy/billing/daily"

func TestManagedAttachmentTransitions(t *testing.T) {
	dailyPolicy := policy(statement("s3:GetObject", daily))
	archivePolicy := policy(statement("s3:GetObject", archive))
	for _, tt := range []struct {
		name, change, added, removed, intent string
		exit                                 int
		attachments                          []map[string]any
	}{
		{"attach", "widened", archive, "", "outside_approved", 1, []map[string]any{
			attachment("archive", "create", nil, attached(role, archiveARN)),
		}},
		{"detach", "narrowed", "", archive, "not_applicable", 0, []map[string]any{
			attachment("archive", "delete", attached(role, archiveARN), nil),
		}},
		{"switch", "widened_and_narrowed", archive, daily, "outside_approved", 1, []map[string]any{
			managedResource("aws_iam_role_policy_attachment", "reports", []string{"delete", "create"}, attached(role, dailyARN), attached(role, archiveARN)),
		}},
		{"parallel attachment already grants scope", "widened", daily, "", "within_approved", 0, []map[string]any{
			attachment("archive", "no-op", attached(role, archiveARN), attached(role, archiveARN)),
			managedResource("aws_iam_role_policy_attachment", "reports", []string{"create", "delete"}, attached(role, archiveARN), attached(role, dailyARN)),
		}},
		{"equivalent attachment address change", "unchanged", "", "", "not_applicable", 0, []map[string]any{
			attachment("old", "delete", attached(role, archiveARN), nil),
			attachment("new", "create", nil, attached(role, archiveARN)),
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changes := []map[string]any{
				customerPolicy("archive", "no-op", archiveARN, archivePolicy, archivePolicy),
				customerPolicy("daily", "no-op", dailyARN, dailyPolicy, dailyPolicy),
			}
			report := Analyze(plan(append(changes, tt.attachments...)...), example(t, "workloads.json"))
			if report.ExitCode() != tt.exit || len(report.ManagedPolicies) != 1 || len(report.Reviews) != 0 {
				t.Fatalf("unexpected report: %+v", report)
			}
			result := report.ManagedPolicies[0]
			if result.PolicyChange != tt.change || result.Intent != tt.intent || result.Inventory.Ref != "inventory#/workloads/0" ||
				len(result.Attachments) != len(tt.attachments) {
				t.Fatalf("unexpected comparison: %+v", result)
			}
			checkDelta(t, result.Added, tt.added)
			checkDelta(t, result.Removed, tt.removed)
		})
	}
}

func TestSharedManagedPolicyUpdate(t *testing.T) {
	const secondRole = "archive-reader"
	doc := customerPolicy("reports", "update", archiveARN,
		policy(statement("s3:GetObject", daily)), policy(statement("s3:GetObject", daily), statement("s3:GetObject", archive)))
	billing := attachment("billing", "no-op", attached(role, archiveARN), attached(role, archiveARN))
	reader := attachment("reader", "no-op", attached(secondRole, archiveARN), attached(secondRole, archiveARN))
	entries := []inventoryEntry{
		{Workload: "billing exporter", Role: role, Approved: []Permission{{"s3:GetObject", daily}}},
		{Workload: "archive reader", Role: secondRole, Approved: []Permission{{"s3:GetObject", archive}}},
	}
	report := Analyze(plan(doc, billing, reader), marshal(map[string]any{"workloads": entries}))
	if report.ExitCode() != 1 || len(report.ManagedPolicies) != 2 || !report.OutsideApproved {
		t.Fatalf("unexpected report: %+v", report)
	}
	a, b := report.ManagedPolicies[0], report.ManagedPolicies[1]
	if a.Role != secondRole || a.Intent != "within_approved" || b.Role != role || b.Intent != "outside_approved" ||
		a.PolicyChange != "widened" || b.PolicyChange != "widened" {
		t.Fatalf("shared document did not produce separate role results: %+v %+v", a, b)
	}
	link := b.Attachments[0]
	if link.ChangeRef != "plan#/resource_changes/1/change" || link.Before.Document.PolicyRef != "plan#/resource_changes/0/change/before/policy" ||
		link.After.Document.PolicyRef != "plan#/resource_changes/0/change/after/policy" || link.After.Document.Statements[1].Pointer != "#/Statement/1" ||
		link.After.PolicyARNRef != "plan#/resource_changes/1/change/after/policy_arn" || b.Inventory.Ref != "inventory#/workloads/0" {
		t.Fatalf("missing evidence: %+v", link)
	}
}

func TestManagedPolicyProvenance(t *testing.T) {
	doc := policy(statement("s3:GetObject", archive))
	existing := customerPolicy("reports", "no-op", archiveARN, doc, doc)
	newAttachment := attachment("archive", "create", nil, attached(role, archiveARN))
	unknown := attachment("unknown", "create", nil, map[string]any{"role": role})
	unknown["change"].(map[string]any)["after_unknown"] = map[string]bool{"policy_arn": true}
	wrongPhase := managedResource("aws_iam_policy", "deleted", []string{"delete"}, map[string]any{"arn": archiveARN, "policy": doc}, nil)
	for _, tt := range []struct {
		name, reason string
		changes      []map[string]any
	}{
		{"unknown ARN", "policy_arn is unknown at plan time", []map[string]any{existing, unknown}},
		{"wrong plan phase", "same plan phase", []map[string]any{wrongPhase, newAttachment}},
		{"ambiguity", "ambiguous policy ARN match", []map[string]any{existing, customerPolicy("duplicate", "no-op", archiveARN, doc, doc), newAttachment}},
		{"outside partition", "literal customer-managed IAM policy ARN", []map[string]any{attachment("external", "create", nil, attached(role, "arn:aws:iam::aws:policy/example"))}},
		{"contradictory no-op", "Terraform no-op policy snapshots disagree", []map[string]any{customerPolicy("bad", "no-op", archiveARN, policy(), doc), newAttachment}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := Analyze(plan(tt.changes...), example(t, "workloads.json"))
			if report.ExitCode() != 2 || report.OutsideApproved || len(report.ManagedPolicies) != 1 {
				t.Fatalf("unexpected report: %+v", report)
			}
			comparison := report.ManagedPolicies[0]
			if len(comparison.Issues) == 0 || !strings.Contains(comparison.Issues[0].Reason, tt.reason) || comparison.PolicyChange != "unknown" {
				t.Fatalf("wrong uncertainty: %+v", comparison)
			}
		})
	}
}

func TestManagedPolicySensitiveData(t *testing.T) {
	doc := policy(statement("s3:GetObject", archive))
	changed := customerPolicy("reports", "update", archiveARN, doc, doc)
	changed["change"].(map[string]any)["after_sensitive"] = map[string]bool{"policy": true}
	attached := attachment("archive", "no-op", attached(role, archiveARN), attached(role, archiveARN))
	report := Analyze(plan(changed, attached), example(t, "workloads.json"))
	for _, format := range []string{"markdown", "json"} {
		var output strings.Builder
		if err := Render(&output, format, report); err != nil {
			t.Fatal(err)
		}
		if report.ExitCode() != 2 || strings.Contains(output.String(), archive) || strings.Contains(output.String(), archiveARN) {
			t.Fatalf("sensitive evidence leaked or was marked complete in %s:\n%s", format, &output)
		}
	}
}

func TestUnresolvedAttachmentRoleDoesNotAffectInlineComparison(t *testing.T) {
	doc := policy(statement("s3:GetObject", archive))
	baseline := customerPolicy("reports", "no-op", archiveARN, doc, doc)
	unknown := attachment("unknown", "create", nil, map[string]any{"policy_arn": archiveARN})
	unknown["change"].(map[string]any)["after_unknown"] = map[string]bool{"role": true}
	known := attachment("billing", "create", nil, attached(role, archiveARN))
	inline := update(policy(), doc)
	report := Analyze(plan(baseline, unknown, known, inline), example(t, "workloads.json"))
	if report.ExitCode() != 2 || !report.OutsideApproved || len(report.ManagedPolicies) != 2 || report.Reviews[0].Intent != "outside_approved" ||
		report.ManagedPolicies[0].Role != "" || report.ManagedPolicies[1].Role != role || report.ManagedPolicies[1].Intent != "unknown" {
		t.Fatalf("unresolved role did not stay visible with the confirmed inline finding: %+v", report)
	}
}

func customerPolicy(name, action, arn, before, after string) map[string]any {
	return managedResource("aws_iam_policy", name, []string{action},
		map[string]any{"arn": arn, "policy": before}, map[string]any{"arn": arn, "policy": after})
}

func attached(role, arn string) map[string]any {
	return map[string]any{"role": role, "policy_arn": arn}
}

func attachment(name, action string, before, after map[string]any) map[string]any {
	return managedResource("aws_iam_role_policy_attachment", name, []string{action}, before, after)
}

func managedResource(kind, name string, actions []string, before, after any) map[string]any {
	return map[string]any{
		"address": kind + "." + name, "mode": "managed", "type": kind,
		"change": map[string]any{"actions": actions, "before": before, "after": after},
	}
}
