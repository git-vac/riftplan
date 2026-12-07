package review

import (
	"fmt"
	"strings"
)

func renderTrustReview(md *strings.Builder, result TrustReview) {
	heading := "GitHub Actions trust for " + code(result.Address)
	if result.Role != "" {
		heading = "GitHub Actions trust for " + code(result.Role)
	}
	fmt.Fprintf(md, "\n## %s\n\n", heading)
	for _, delta := range result.OutsideApproved {
		fmt.Fprintf(md, "Newly trusted GitHub identity outside approved intent %s.\n\n", code(delta.Example))
	}
	switch result.PolicyChange {
	case "unknown":
		fmt.Fprint(md, "Riftplan could not determine the change in supported GitHub trust.\n\n")
	case "unchanged":
		fmt.Fprint(md, "No semantic change in the supported GitHub trust.\n\n")
	}
	fmt.Fprintf(md, "- **Trust change** %s · **Inventory intent** %s · **Coverage** %s\n",
		code(result.PolicyChange), code(result.Intent), code(result.Coverage))
	fmt.Fprintf(md, "- IAM role %s at %s", code(result.Address), code(result.ChangeRef))
	if len(result.Actions) > 0 {
		fmt.Fprintf(md, " (%s)", code(strings.Join(result.Actions, ", ")))
	}
	if result.PreviousAddress != "" && result.PreviousAddress != result.Address {
		fmt.Fprintf(md, " · previous address %s", code(result.PreviousAddress))
	}
	fmt.Fprintln(md)
	renderTrustSnapshot(md, "Before", result.Before)
	renderTrustSnapshot(md, "After", result.After)
	renderTrustDeltas(md, "Newly admitted", result.Added)
	renderTrustDeltas(md, "Removed from trust", result.Removed)
	if result.Inventory != nil {
		fmt.Fprintf(md, "- Approved deployment identities for %s at %s\n",
			strings.ReplaceAll(result.Inventory.Workload, "_", "\\_"), code(result.Inventory.Ref+"/approved_deployment_subjects"))
		for i, subject := range result.Inventory.ApprovedSubjects {
			fmt.Fprintf(md, "  - %s %s\n", code(fmt.Sprintf("/%d", i)), code(subject))
		}
		if result.Inventory.ApprovedSubjects != nil && len(result.Inventory.ApprovedSubjects) == 0 {
			fmt.Fprintln(md, "  - No subjects approved.")
		}
	}
	if result.S3Context.Coverage == "verified_unchanged_sources" {
		fmt.Fprintln(md, "- Existing S3 scope in verified unchanged policy sources")
		for _, grant := range result.S3Context.Grants {
			fmt.Fprintf(md, "  - %s\n", renderPermission(grant))
		}
		renderS3TrustSources(md, "Before", result.S3Context.Before)
		renderS3TrustSources(md, "After", result.S3Context.After)
	} else {
		fmt.Fprintln(md, "- Existing S3 scope could not be established from supported unchanged policy sources in this plan.")
	}
	for _, issue := range result.Issues {
		fmt.Fprintf(md, "- %s\n", markdownIssue(issue))
	}
}

func renderTrustSnapshot(md *strings.Builder, label string, snapshot TrustSnapshot) {
	fmt.Fprintf(md, "- %s trust policy %s (%s). Role name %s (%s).\n",
		label, code(snapshot.PolicyRef), snapshot.PolicyState, code(snapshot.RoleRef), snapshot.RoleState)
	for _, statement := range snapshot.Statements {
		fmt.Fprintf(md, "  - %s matches %s with issuer %s and audience %s (audience at %s).\n",
			code(statement.SubjectRef), codeList(statement.Subjects), code(statement.Issuer), code(statement.Audience), code(statement.AudienceRef))
	}
}

func renderTrustDeltas(md *strings.Builder, label string, deltas []TrustDelta) {
	for _, delta := range deltas {
		fmt.Fprintf(md, "- %s %s", label, code(delta.Subject))
		if len(delta.Except) > 0 {
			fmt.Fprintf(md, " except %s", codeList(delta.Except))
		}
		fmt.Fprintln(md)
	}
}

func codeList(values []string) string {
	items := make([]string, len(values))
	for i, value := range values {
		items[i] = code(value)
	}
	return strings.Join(items, ", ")
}

func renderS3TrustSources(md *strings.Builder, label string, sources []S3TrustSource) {
	for _, source := range sources {
		pointers := make([]string, len(source.Statements))
		for i, statement := range source.Statements {
			pointers[i] = statement.Pointer
		}
		fmt.Fprintf(md, "  - %s %s at %s", label, code(source.Address), code(source.PolicyRef))
		if len(pointers) > 0 {
			fmt.Fprintf(md, " · %s", codeList(pointers))
		}
		fmt.Fprintf(md, " · role %s", code(source.RoleRef))
		if source.AttachmentRef != "" {
			fmt.Fprintf(md, " · attachment %s", code(source.AttachmentRef))
		}
		fmt.Fprintln(md)
	}
}
