package review

import (
	"fmt"
	"slices"
	"strings"
)

const trustScope = "Trust reviews compare supported GitHub Actions branch subjects in the role trust policy."

type TrustReview struct {
	Address         string          `json:"address"`
	PreviousAddress string          `json:"previous_address,omitempty"`
	ChangeRef       string          `json:"change_ref"`
	Actions         []string        `json:"terraform_actions"`
	Role            string          `json:"role,omitempty"`
	Before          TrustSnapshot   `json:"before"`
	After           TrustSnapshot   `json:"after"`
	Inventory       *TrustInventory `json:"inventory,omitempty"`
	Coverage        string          `json:"coverage"`
	PolicyChange    string          `json:"policy_change"`
	Intent          string          `json:"intent"`
	Added           []TrustDelta    `json:"added"`
	Removed         []TrustDelta    `json:"removed"`
	OutsideApproved []TrustDelta    `json:"outside_approved"`
	S3Context       S3TrustContext  `json:"s3_context"`
	Issues          []Issue         `json:"issues"`
}

type TrustSnapshot struct {
	Role        string           `json:"role,omitempty"`
	RoleRef     string           `json:"role_ref"`
	RoleState   string           `json:"role_state"`
	PolicyRef   string           `json:"policy_ref"`
	PolicyState string           `json:"policy_state"`
	Statements  []TrustStatement `json:"statements,omitempty"`
}

type TrustInventory struct {
	Ref              string   `json:"ref"`
	Workload         string   `json:"workload"`
	ApprovedSubjects []string `json:"approved_deployment_subjects"`
}

type TrustDelta struct {
	Subject string   `json:"subject"`
	Except  []string `json:"except,omitempty"`
	Example string   `json:"example"`
}

type S3TrustContext struct {
	Coverage string          `json:"coverage"`
	Grants   []Permission    `json:"grants,omitempty"`
	Before   []S3TrustSource `json:"before,omitempty"`
	After    []S3TrustSource `json:"after,omitempty"`
}

type S3TrustSource struct {
	Address       string      `json:"address"`
	RoleRef       string      `json:"role_ref"`
	PolicyRef     string      `json:"policy_ref"`
	AttachmentRef string      `json:"attachment_ref,omitempty"`
	Statements    []Statement `json:"statements"`
}

type trustSide struct {
	TrustSnapshot
	rawPolicy string
	provider  string
	issues    []Issue
}

func (r *Report) reviewTrust(changes []plannedResource, inventory inventoryFile) {
	for _, change := range changes {
		result, reviewed := analyzeTrust(change, inventory)
		if !reviewed {
			continue
		}
		contextRole := ""
		if result.Before.Role == result.Role && result.After.Role == result.Role {
			contextRole = result.Role
		}
		result.S3Context = r.trustS3Context(contextRole)
		r.TrustReviews = append(r.TrustReviews, result)
		r.record(len(result.OutsideApproved) > 0, result.Issues)
	}
	if len(r.TrustReviews) > 0 {
		if len(r.Reviews) == 0 && len(r.ManagedPolicies) == 0 {
			r.Scope = trustScope + " Effective AWS access depends on additional policies and controls."
		} else {
			r.Scope = trustScope + " " + r.Scope
		}
	}
}

func analyzeTrust(change plannedResource, inventory inventoryFile) (TrustReview, bool) {
	actions := supportedActions(change.resourceChange)
	before, after := readTrustSide(change, "before", actions), readTrustSide(change, "after", actions)
	base := TrustReview{
		Address: change.Address, PreviousAddress: change.PreviousAddress, ChangeRef: change.ref, Actions: actions,
		Coverage: "incomplete", PolicyChange: "unknown", Intent: "unknown",
		Added: []TrustDelta{}, Removed: []TrustDelta{}, OutsideApproved: []TrustDelta{}, Issues: []Issue{},
	}
	// Identical readable snapshots prove the trust field itself was untouched,
	// even on roles that use other identity providers or service principals.
	if actions != nil && before.RoleState == "known" && after.RoleState == "known" && before.Role == after.Role &&
		before.PolicyState == "unsupported" && after.PolicyState == "unsupported" && before.rawPolicy == after.rawPolicy &&
		len(before.issues) == 1 && len(after.issues) == 1 {
		return base, false
	}
	if withhold(before.RoleState) || withhold(after.RoleState) {
		before.Role, after.Role = "", ""
		before.Statements, after.Statements = nil, nil
	}
	if withhold(before.PolicyState) || withhold(after.PolicyState) {
		before.Statements, after.Statements = nil, nil
	}
	base.Before, base.After = before.TrustSnapshot, after.TrustSnapshot
	base.Issues = append(base.Issues, before.issues...)
	base.Issues = append(base.Issues, after.issues...)
	if actions == nil {
		base.Issues = append(base.Issues, Issue{Ref: change.ref + "/actions", Reason: "Terraform actions are outside supported trust coverage"})
	}
	if before.Role != "" && after.Role != "" && before.Role != after.Role {
		base.Issues = append(base.Issues, Issue{Ref: change.ref, Reason: "trust comparison requires the same role name before and after"})
		return base, true
	}
	if before.provider != "" && after.provider != "" && before.provider != after.provider {
		base.Issues = append(base.Issues, Issue{Ref: change.ref, Reason: "trust comparison requires the same GitHub OIDC provider before and after"})
	}
	base.Role = after.Role
	if base.Role == "" {
		base.Role = before.Role
	}
	canCompare := len(base.Issues) == 0
	if base.Role != "" {
		entry, ref, ownerIssue := findOwner(base.Role, inventory)
		if ownerIssue != nil {
			base.Issues = append(base.Issues, *ownerIssue)
		} else {
			base.Inventory = &TrustInventory{Ref: ref, Workload: entry.Workload, ApprovedSubjects: entry.ApprovedSubjects}
		}
	}
	if !canCompare {
		return base, true
	}
	base.compareTrustSubjects(trustGrants(before.Statements), trustGrants(after.Statements), slices.Equal(actions, []string{"no-op"}))
	return base, true
}

func readTrustSide(change plannedResource, side string, actions []string) trustSide {
	path := change.ref + "/" + side
	absent := absentOnSide(actions, side)
	attributes, snapshotIssue := snapshotValues(change.Change[side], path, absent)
	role, roleState, roleIssue := readAttribute(change.Change, attributes, change.ref, side, "name", absent)
	document, policyState, policyIssue := readAttribute(change.Change, attributes, change.ref, side, "assume_role_policy", absent)
	result := trustSide{
		TrustSnapshot: TrustSnapshot{
			Role: role, RoleRef: path + "/name", RoleState: roleState,
			PolicyRef: path + "/assume_role_policy", PolicyState: policyState,
		},
		rawPolicy: document,
	}
	for _, issue := range []*Issue{snapshotIssue, roleIssue, policyIssue} {
		if issue != nil {
			result.issues = append(result.issues, *issue)
		}
	}
	if roleState == "known" && !roleName.MatchString(role) {
		result.Role, result.RoleState = "", "invalid"
		result.issues = append(result.issues, Issue{Ref: result.RoleRef, Reason: "expected a nonempty IAM role name"})
	}
	if policyState == "known" {
		statements, provider, issue := parseTrustPolicy(document)
		switch {
		case issue != nil:
			result.PolicyState = "unsupported"
			result.issues = append(result.issues, Issue{Ref: result.PolicyRef + issue.Ref, Reason: issue.Reason})
		case len(statements) == 0:
			result.PolicyState = "empty"
		default:
			result.Statements, result.provider = statements, provider
		}
	}
	return result
}

func (result *TrustReview) compareTrustSubjects(before, after []Permission, noOp bool) {
	added, removed := trustDifference(after, before), trustDifference(before, after)
	if noOp && (len(added) > 0 || len(removed) > 0) {
		result.Issues = append(result.Issues, Issue{Ref: result.ChangeRef, Reason: "Terraform no-op snapshots have different supported trust subjects"})
		return
	}
	result.Coverage, result.Added, result.Removed = "trust_delta", added, removed
	result.PolicyChange = classifyChange(len(added), len(removed))
	if len(added) == 0 {
		result.Intent = "not_applicable"
		if result.Inventory != nil {
			result.Coverage = "trust_delta_and_intent"
		}
		return
	}
	if result.Inventory == nil {
		return
	}
	if result.Inventory.ApprovedSubjects == nil {
		result.Issues = append(result.Issues, Issue{
			Ref: result.Inventory.Ref + "/approved_deployment_subjects", Reason: "missing approved deployment subjects for newly admitted identities",
		})
		return
	}
	baseline := slices.Clone(before)
	for _, subject := range result.Inventory.ApprovedSubjects {
		baseline = append(baseline, Permission{Resource: subject})
	}
	result.OutsideApproved = trustDifference(after, baseline)
	result.Coverage, result.Intent = "trust_delta_and_intent", "within_approved"
	if len(result.OutsideApproved) > 0 {
		result.Intent = "outside_approved"
	}
}

func trustGrants(statements []TrustStatement) []Permission {
	var grants []Permission
	for _, statement := range statements {
		for _, subject := range statement.Subjects {
			grants = append(grants, Permission{Resource: subject})
		}
	}
	return grants
}

func trustDifference(allow, subtract []Permission) []TrustDelta {
	result := []TrustDelta{}
	for _, delta := range difference(allow, subtract) {
		example := delta.Resource
		if prefix, wildcard := strings.CutSuffix(delta.Resource, "*"); wildcard {
			example = prefix + "riftplan-review-branch"
			for i := 1; slices.Contains(delta.Except, example); i++ {
				example = fmt.Sprintf("%sriftplan-review-branch-%d", prefix, i)
			}
		}
		result = append(result, TrustDelta{Subject: delta.Resource, Except: delta.Except, Example: example})
	}
	return result
}

func (r Report) trustS3Context(role string) S3TrustContext {
	context := S3TrustContext{Coverage: "no_verified_unchanged_sources"}
	if role == "" {
		return context
	}
	for _, result := range r.Reviews {
		if result.PolicyChange == "unchanged" && result.Before.Role == role && result.After.Role == role {
			beforeAddress := result.PreviousAddress
			if beforeAddress == "" {
				beforeAddress = result.Address
			}
			context.Before = append(context.Before, S3TrustSource{Address: beforeAddress, RoleRef: result.Before.RoleRef, PolicyRef: result.Before.PolicyRef, Statements: result.Before.Statements})
			context.After = append(context.After, S3TrustSource{Address: result.Address, RoleRef: result.After.RoleRef, PolicyRef: result.After.PolicyRef, Statements: result.After.Statements})
		}
	}
	for _, result := range r.ManagedPolicies {
		if result.Role != role || result.PolicyChange != "unchanged" {
			continue
		}
		for _, attachment := range result.Attachments {
			for _, phase := range []struct {
				side    AttachmentSnapshot
				sources *[]S3TrustSource
			}{{attachment.Before, &context.Before}, {attachment.After, &context.After}} {
				if doc := phase.side.Document; phase.side.Role == role && doc != nil {
					*phase.sources = append(*phase.sources, S3TrustSource{
						Address: doc.Address, RoleRef: phase.side.RoleRef, PolicyRef: doc.PolicyRef,
						AttachmentRef: attachment.ChangeRef, Statements: doc.Statements,
					})
				}
			}
		}
	}
	var permissions []Permission
	for _, source := range context.After {
		permissions = append(permissions, statementGrants(source.Statements)...)
	}
	if len(context.Before) > 0 && len(context.After) > 0 {
		context.Coverage = "verified_unchanged_sources"
		context.Grants = maximal(permissions)
	}
	return context
}
