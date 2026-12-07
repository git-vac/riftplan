package review

import (
	"strings"
	"testing"
)

const exampleSubjectPrefix = "repo:example-org/billing-exporter:ref:refs/heads/"
const exampleProvider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

func TestTrustDifferenceAndWitness(t *testing.T) {
	baseline := trustDocument("StringEquals", exampleSubjectPrefix+"main")
	candidate := trustDocument("StringLike", exampleSubjectPrefix+"*")
	report := Analyze(plan(trustChange(role, baseline, candidate)), example(t, "trust-workloads.json"))
	if report.ExitCode() != ExitOutside || len(report.TrustReviews) != 1 || !report.OutsideApproved {
		t.Fatalf("unexpected report: %+v", report)
	}
	result := report.TrustReviews[0]
	if result.PolicyChange != "widened" || result.Intent != "outside_approved" || len(result.OutsideApproved) != 1 {
		t.Fatalf("unexpected trust comparison: %+v", result)
	}
	delta := result.OutsideApproved[0]
	permission := Permission{Resource: delta.Example}
	if !validSubject(delta.Example, false) || !coveredBy(permission, Permission{Resource: delta.Subject}) {
		t.Fatalf("example is outside the candidate: %+v", delta)
	}
	priorOrApproved := append(trustGrants(result.Before.Statements), Permission{Resource: exampleSubjectPrefix + "release"})
	for _, exclusion := range priorOrApproved {
		if coveredBy(permission, exclusion) {
			t.Fatalf("example matches baseline or approval: %+v", delta)
		}
	}
	if result.After.Statements[0].SubjectRef != "#/Statement/0/Condition/StringLike/"+githubIssuer+":sub" ||
		result.Inventory.Ref != "inventory#/workloads/0" || !strings.HasSuffix(result.After.PolicyRef, "/after/assume_role_policy") {
		t.Fatalf("missing evidence: %+v", result)
	}

	// Deliberately approve the first synthetic witness and require a new one.
	inventory := []byte(`{"workloads":[{"workload":"billing exporter","role":"billing-exporter","approved":[],"approved_deployment_subjects":["` +
		delta.Example + `"]}]}`)
	retry := Analyze(plan(trustChange(role, baseline, candidate)), inventory).TrustReviews[0].OutsideApproved[0]
	if retry.Example == delta.Example || !validSubject(retry.Example, false) {
		t.Fatalf("the witness still matches an approved value: %+v", retry)
	}
}

func TestTrustControls(t *testing.T) {
	main := exampleSubjectPrefix + "main"
	release := exampleSubjectPrefix + "release"
	all := exampleSubjectPrefix + "*"
	immutable := "repo:example-org@1234/billing-exporter@5678:ref:refs/heads/"
	for _, tt := range []struct {
		name, before, after, change, intent string
		exit                                int
	}{
		{"equivalent order and operator", trustDocument("StringEquals", main, release), "\n" + trustDocument("StringLike", release, main), "unchanged", "not_applicable", 0},
		{"narrowed", trustDocument("StringLike", all), trustDocument("StringEquals", main), "narrowed", "not_applicable", 0},
		{"approved", trustDocument("StringEquals", main), trustDocument("StringEquals", main, release), "widened", "within_approved", 0},
		{"immutable", trustDocument("StringEquals", immutable+"main"), trustDocument("StringLike", immutable+"*"), "widened", "outside_approved", 1},
		{"immutable and legacy are distinct", trustDocument("StringEquals", main), trustDocument("StringEquals", immutable+"main"), "widened_and_narrowed", "outside_approved", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := Analyze(plan(trustChange(role, tt.before, tt.after)), example(t, "trust-workloads.json"))
			result := report.TrustReviews[0]
			if report.ExitCode() != tt.exit || result.PolicyChange != tt.change || result.Intent != tt.intent {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestTrustUnsupportedValuesAndRedaction(t *testing.T) {
	before := trustDocument("StringEquals", exampleSubjectPrefix+"main")
	for _, tt := range []struct {
		name, after, reason string
		mask                map[string]bool
	}{
		{"operator", trustDocument("StringNotLike", exampleSubjectPrefix+"main"), "unsupported condition operator", nil},
		{"conditional wildcard", trustDocument("StringLike", exampleSubjectPrefix+"releases/*"), "supported GitHub branch subject", nil},
		{"literal wildcard", trustDocument("StringEquals", exampleSubjectPrefix+"*"), "supported GitHub branch subject", nil},
		{"unsupported default subject", trustDocument("StringEquals", "repo:example-org/billing-exporter:pull_request"), "supported GitHub branch subject", nil},
		{"principal", strings.Replace(before, "Federated", "Service", 1), "expected only a Federated", nil},
		{"issuer", strings.Replace(before, exampleProvider, "arn:aws:iam::123456789012:oidc-provider/example.com", 1), "provider ARN", nil},
		{"audience", strings.Replace(before, stsAudience, "wrong-audience", 1), "matching only sts.amazonaws.com", nil},
		{"unknown", before, "unknown at plan time", map[string]bool{"assume_role_policy": true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			change := trustChange(role, before, tt.after)
			if tt.mask != nil {
				change["change"].(map[string]any)["after_unknown"] = tt.mask
			}
			report := Analyze(plan(change), example(t, "trust-workloads.json"))
			result := report.TrustReviews[0]
			if report.ExitCode() != ExitIncomplete || report.OutsideApproved || result.PolicyChange != "unknown" ||
				len(result.Issues) == 0 || !strings.Contains(result.Issues[0].Reason, tt.reason) {
				t.Fatalf("unexpected review: %+v", report)
			}
		})
	}
	secret := trustDocument("StringEquals", exampleSubjectPrefix+"private-marker")
	change := trustChange(role, secret, secret)
	change["change"].(map[string]any)["after_sensitive"] = map[string]bool{"assume_role_policy": true}
	report := Analyze(plan(change), example(t, "trust-workloads.json"))
	for _, format := range []string{"json", "markdown"} {
		var output strings.Builder
		if err := Render(&output, format, report); err != nil {
			t.Fatal(err)
		}
		if report.ExitCode() != ExitIncomplete || strings.Contains(output.String(), "private-marker") ||
			strings.Contains(output.String(), exampleProvider) {
			t.Fatalf("sensitive trust evidence leaked in %s:\n%s", format, &output)
		}
	}
}

func TestTrustMixedAndS3Context(t *testing.T) {
	baseline := trustDocument("StringEquals", exampleSubjectPrefix+"main")
	candidate := trustDocument("StringLike", exampleSubjectPrefix+"*")
	second := trustChange("archive-reader", baseline, baseline)
	second["change"].(map[string]any)["after_unknown"] = map[string]bool{"assume_role_policy": true}
	inlineDocument := policy(statement("s3:GetObject", daily))
	inline := update(inlineDocument, inlineDocument)
	inline["change"].(map[string]any)["actions"] = []string{"no-op"}
	report := Analyze(plan(trustChange(role, baseline, candidate), second, inline), example(t, "trust-workloads.json"))
	if report.ExitCode() != ExitIncomplete || !report.OutsideApproved || len(report.TrustReviews) != 2 {
		t.Fatalf("mixed review lost a finding: %+v", report)
	}
	context := report.TrustReviews[0].S3Context
	if context.Coverage != "verified_unchanged_sources" || len(context.Grants) != 1 ||
		context.Grants[0].Resource != daily || len(context.After) != 1 ||
		context.After[0].PolicyRef != "plan#/resource_changes/2/change/after/policy" ||
		context.After[0].Statements[0].Pointer != "#/Statement/0" {
		t.Fatalf("missing S3 context: %+v", context)
	}
	if other := report.TrustReviews[1].S3Context; other.Coverage != "no_verified_unchanged_sources" {
		t.Fatalf("wrong role received context: %+v", other)
	}
}

func TestTrustS3ContextRequiresRoleOnBothSides(t *testing.T) {
	document := trustDocument("StringEquals", exampleSubjectPrefix+"main")
	deletion := managedResource("aws_iam_role", role, []string{"delete"},
		map[string]any{"name": role, "assume_role_policy": document}, nil)
	inlineDocument := policy(statement("s3:GetObject", daily))
	inline := update(inlineDocument, inlineDocument)
	report := Analyze(plan(deletion, inline), example(t, "trust-workloads.json"))
	result := report.TrustReviews[0]
	if report.ExitCode() != ExitClean || result.PolicyChange != "narrowed" ||
		result.S3Context.Coverage != "no_verified_unchanged_sources" {
		t.Fatalf("reported surviving S3 context for a deleted role: %+v", result)
	}
}

func trustDocument(operator string, subjects ...string) string {
	conditions := map[string]any{"StringEquals": map[string]any{githubIssuer + ":aud": stsAudience}}
	if operator == "StringEquals" {
		conditions["StringEquals"].(map[string]any)[githubIssuer+":sub"] = subjects
	} else {
		conditions[operator] = map[string]any{githubIssuer + ":sub": subjects}
	}
	return string(marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Effect": "Allow", "Principal": map[string]string{"Federated": exampleProvider}, "Action": webIdentity,
			"Condition": conditions,
		}},
	}))
}

func trustChange(name, before, after string) map[string]any {
	return managedResource("aws_iam_role", name, []string{"update"},
		map[string]any{"name": name, "assume_role_policy": before},
		map[string]any{"name": name, "assume_role_policy": after})
}
