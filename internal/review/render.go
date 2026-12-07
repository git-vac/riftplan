package review

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
)

func Render(out io.Writer, format string, report Report) error {
	if format == "json" {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# Riftplan review\n\n**Review status** %s · **New scope outside approved intent** %s\n\n%s\n",
		report.Status, outsideStatus(report), report.Scope)
	for _, issue := range report.Issues {
		fmt.Fprintf(&md, "\n- %s\n", markdownIssue(issue))
	}
	if len(report.Reviews) == 0 && len(report.ManagedPolicies) == 0 && len(report.TrustReviews) == 0 {
		fmt.Fprintln(&md, "\nNo supported inline role policies were reviewed.")
	}
	for _, result := range report.TrustReviews {
		renderTrustReview(&md, result)
	}
	for _, result := range report.Reviews {
		renderPolicy(&md, result)
	}
	for _, result := range report.ManagedPolicies {
		renderManagedPolicy(&md, result)
	}
	if len(report.OutsideCoverage) > 0 {
		fmt.Fprintln(&md, "\n## Resources outside coverage")
		for _, resource := range report.OutsideCoverage {
			fmt.Fprintf(&md, "\n- %s at %s. %s", code(resource.Address), code(resource.Ref), resource.Reason)
		}
		fmt.Fprintln(&md)
	}
	_, err := io.WriteString(out, md.String())
	return err
}

func outsideStatus(report Report) string {
	if report.OutsideApproved {
		return "confirmed"
	}
	if report.Status != "complete" {
		return "undetermined"
	}
	return "none found within coverage"
}

func renderPolicy(md *strings.Builder, result PolicyReview) {
	fmt.Fprintf(md, "\n## %s\n\n", code(result.Address))
	if result.PreviousAddress != "" && result.PreviousAddress != result.Address {
		fmt.Fprintf(md, "Previous Terraform address %s.\n\n", code(result.PreviousAddress))
	}
	var subject string
	switch {
	case result.Inventory != nil:
		subject = "The " + strings.ReplaceAll(result.Inventory.Workload, "_", "\\_") + "’s inline identity policy"
	case result.Role != "":
		subject = "The inline identity policy for " + code(result.Role)
	default:
		subject = "This inline identity policy"
	}
	for _, delta := range result.Added {
		fmt.Fprintf(md, "%s would newly allow %s.\n\n", subject, renderDelta(delta))
	}
	for _, delta := range result.Removed {
		fmt.Fprintf(md, "%s would remove its allowance for %s.\n\n", subject, renderDelta(delta))
	}
	switch result.PolicyChange {
	case "unknown":
		fmt.Fprint(md, "Riftplan could not determine the policy change.\n\n")
	case "unchanged":
		fmt.Fprint(md, "No semantic change within supported coverage.\n\n")
	}
	for _, delta := range result.OutsideApproved {
		fmt.Fprintf(md, "The approved inventory entry does not cover the new allowance for %s.\n\n", renderDelta(delta))
	}
	if result.Intent == "within_approved" {
		fmt.Fprint(md, "The new allowance stays within the approved inventory.\n\n")
	}
	renderAssessment(md, result.Outcome)
	fmt.Fprintf(md, "- Terraform change %s", code(result.ChangeRef))
	if len(result.Actions) > 0 {
		fmt.Fprintf(md, " (%s)", code(strings.Join(result.Actions, ", ")))
	}
	if result.Role != "" {
		fmt.Fprintf(md, " for role %s", code(result.Role))
	}
	fmt.Fprintln(md)
	renderSnapshot(md, "Before", result.Before)
	renderSnapshot(md, "After", result.After)
	renderInventoryAndIssues(md, result.Outcome)
}

func renderManagedPolicy(md *strings.Builder, result ManagedPolicyReview) {
	heading := "Managed policies with unresolved roles"
	subject := "This role"
	if result.Role != "" {
		heading = "Managed policy attachments for " + code(result.Role)
		subject = "The role " + code(result.Role)
	}
	if result.Inventory != nil {
		subject = "The " + strings.ReplaceAll(result.Inventory.Workload, "_", "\\_")
	}
	fmt.Fprintf(md, "\n## %s\n\n", heading)
	for _, delta := range result.Added {
		fmt.Fprintf(md, "%s would newly gain %s through its plan-visible managed policy attachments.\n\n", subject, renderDelta(delta))
	}
	for _, delta := range result.Removed {
		fmt.Fprintf(md, "%s would lose the allowance for %s through its plan-visible managed policy attachments.\n\n", subject, renderDelta(delta))
	}
	switch result.PolicyChange {
	case "unknown":
		fmt.Fprint(md, "Riftplan could not determine the change in supported managed-policy allowances.\n\n")
	case "unchanged":
		fmt.Fprint(md, "No semantic change in the supported managed-policy allowances for this role.\n\n")
	}
	for _, delta := range result.OutsideApproved {
		fmt.Fprintf(md, "The approved inventory entry does not cover the new allowance for %s.\n\n", renderDelta(delta))
	}
	if result.Intent == "within_approved" {
		fmt.Fprint(md, "The new allowance stays within the approved inventory.\n\n")
	}
	renderAssessment(md, result.Outcome)
	for _, attachment := range result.Attachments {
		fmt.Fprintf(md, "- Attachment %s at %s", code(attachment.Address), code(attachment.ChangeRef))
		if len(attachment.Actions) > 0 {
			fmt.Fprintf(md, " (%s)", code(strings.Join(attachment.Actions, ", ")))
		}
		if attachment.PreviousAddress != "" && attachment.PreviousAddress != attachment.Address {
			fmt.Fprintf(md, " · previous address %s", code(attachment.PreviousAddress))
		}
		fmt.Fprintln(md)
		renderAttachmentSnapshot(md, "Before", attachment.Before)
		renderAttachmentSnapshot(md, "After", attachment.After)
	}
	renderInventoryAndIssues(md, result.Outcome)
}

func renderAttachmentSnapshot(md *strings.Builder, label string, snapshot AttachmentSnapshot) {
	if snapshot.RoleState == "absent" && snapshot.ARNState == "absent" {
		fmt.Fprintf(md, "  - %s attachment absent at %s.\n", label, code(strings.TrimSuffix(snapshot.RoleRef, "/role")))
		return
	}
	fmt.Fprintf(md, "  - %s role %s (%s", label, code(snapshot.RoleRef), snapshot.RoleState)
	if snapshot.Role != "" {
		fmt.Fprintf(md, ", %s", code(snapshot.Role))
	}
	fmt.Fprintf(md, "). Policy ARN %s (%s).\n", code(snapshot.PolicyARNRef), snapshot.ARNState)
	if document := snapshot.Document; document != nil {
		status := strings.Join(document.Actions, ", ")
		if status == "no-op" {
			status = "Terraform marks this document unchanged"
		}
		if status != "" {
			status = ", " + status
		}
		fmt.Fprintf(md, "    - Policy %s matches ARN at %s. Document %s (%s%s).\n",
			code(document.Address), code(document.ARNRef), code(document.PolicyRef), document.State, status)
		renderStatements(md, document.Statements, "      ")
	}
}

func renderAssessment(md *strings.Builder, result Outcome) {
	fmt.Fprintf(md, "- **Policy change** %s · **Inventory intent** %s · **Coverage** %s\n",
		code(result.PolicyChange), code(result.Intent), code(result.Coverage))
}

func renderInventoryAndIssues(md *strings.Builder, result Outcome) {
	if result.Inventory != nil {
		fmt.Fprintf(md, "- Approved inventory %s\n", code(result.Inventory.Ref))
		if len(result.Inventory.Approved) == 0 {
			fmt.Fprintln(md, "  - No approved scopes.")
		}
		for i, permission := range result.Inventory.Approved {
			fmt.Fprintf(md, "  - %s allows %s\n", code(fmt.Sprintf("/approved/%d", i)), renderPermission(permission))
		}
	}
	for _, issue := range result.Issues {
		fmt.Fprintf(md, "- %s\n", markdownIssue(issue))
	}
}

func renderSnapshot(md *strings.Builder, label string, snapshot Snapshot) {
	fmt.Fprintf(md, "- %s policy %s (%s). Role %s (%s", label, code(snapshot.PolicyRef), snapshot.PolicyState,
		code(snapshot.RoleRef), snapshot.RoleState)
	if snapshot.Role != "" {
		fmt.Fprintf(md, ", %s", code(snapshot.Role))
	}
	fmt.Fprintln(md, ")")
	renderStatements(md, snapshot.Statements, "  ")
}

func renderStatements(md *strings.Builder, statements []Statement, indent string) {
	for _, statement := range statements {
		for _, grant := range statement.Grants {
			fmt.Fprintf(md, "%s- %s allows %s\n", indent, code(statement.Pointer), renderPermission(grant))
		}
	}
}

func renderPermission(permission Permission) string {
	return code(permission.Action) + " on " + code(permission.Resource)
}

func renderDelta(delta ScopeDelta) string {
	text := renderPermission(delta.Permission)
	if len(delta.Except) > 0 {
		exclusions := make([]string, len(delta.Except))
		for i, arn := range delta.Except {
			exclusions[i] = code(arn)
		}
		text += " except " + strings.Join(exclusions, ", ")
	}
	return text
}

func markdownIssue(issue Issue) string {
	if issue.Ref == "" {
		return issue.Reason + "."
	}
	return issue.Reason + " at " + code(issue.Ref) + "."
}

func code(value string) string {
	if strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) {
		value = strconv.Quote(value)
	}
	fence := "`"
	for strings.Contains(value, fence) {
		fence += "`"
	}
	if strings.HasPrefix(value, "`") || strings.HasSuffix(value, "`") || strings.TrimSpace(value) != value {
		value = " " + value + " "
	}
	return fence + value + fence
}
