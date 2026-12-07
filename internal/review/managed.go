package review

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const managedScope = "Managed policy reviews compare the union of supported allowances from role attachments visible in this plan."

type ManagedPolicyReview struct {
	Role        string               `json:"role,omitempty"`
	Attachments []AttachmentEvidence `json:"attachments"`
	Outcome
}

type AttachmentEvidence struct {
	Address         string             `json:"address"`
	PreviousAddress string             `json:"previous_address,omitempty"`
	ChangeRef       string             `json:"change_ref"`
	Actions         []string           `json:"terraform_actions"`
	Before          AttachmentSnapshot `json:"before"`
	After           AttachmentSnapshot `json:"after"`
}

type AttachmentSnapshot struct {
	Role         string           `json:"role,omitempty"`
	RoleRef      string           `json:"role_ref"`
	RoleState    string           `json:"role_state"`
	PolicyARNRef string           `json:"policy_arn_ref"`
	ARNState     string           `json:"arn_state"`
	Document     *ManagedDocument `json:"document,omitempty"`
}

type ManagedDocument struct {
	Address    string      `json:"address"`
	ARNRef     string      `json:"arn_ref"`
	PolicyRef  string      `json:"policy_ref"`
	Actions    []string    `json:"terraform_actions"`
	State      string      `json:"state"`
	Statements []Statement `json:"statements,omitempty"`
}

type plannedResource struct {
	resourceChange
	ref string
}

type documentSnapshot struct {
	document  ManagedDocument
	sourceRef string
	arn       string
	arnState  string
	issues    []Issue
}

type attachmentSide struct {
	AttachmentSnapshot
	account string
	arn     string
	issues  []Issue
}

type attachedRole struct {
	ManagedPolicyReview
	before, after []Permission
	account       string
}

var customerPolicyARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:policy/([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]+$`)

func (r *Report) reviewManaged(changes []plannedResource, inventory inventoryFile) {
	beforeDocuments := map[string][]documentSnapshot{}
	afterDocuments := map[string][]documentSnapshot{}
	for _, change := range changes {
		if change.Type != "aws_iam_policy" {
			continue
		}
		before, after := readManagedPolicy(change)
		if before.arnState == "known" {
			beforeDocuments[before.arn] = append(beforeDocuments[before.arn], before)
		}
		if after.arnState == "known" {
			afterDocuments[after.arn] = append(afterDocuments[after.arn], after)
		}
	}
	roles := map[string]*attachedRole{}
	usedDocuments := map[string]bool{}
	var unresolved []Issue
	for _, change := range changes {
		if change.Type != "aws_iam_role_policy_attachment" {
			continue
		}
		actions := supportedActions(change.resourceChange)
		before := readAttachmentSide(change, "before", actions)
		after := readAttachmentSide(change, "after", actions)
		if withhold(before.RoleState) || withhold(after.RoleState) {
			before.withholdRole(change.ref)
			after.withholdRole(change.ref)
		}
		if withhold(before.ARNState) || withhold(after.ARNState) {
			before.withholdARN(change.ref)
			after.withholdARN(change.ref)
		}
		if slices.Equal(actions, []string{"no-op"}) && before.RoleState == "known" && after.RoleState == "known" &&
			before.ARNState == "known" && after.ARNState == "known" && (before.Role != after.Role || before.arn != after.arn) {
			issue := Issue{Ref: change.ref, Reason: "Terraform no-op attachment snapshots disagree on role or policy ARN"}
			before.issues = append(before.issues, issue)
			after.issues = append(after.issues, issue)
		}
		before.link(beforeDocuments, usedDocuments)
		after.link(afterDocuments, usedDocuments)
		evidence := AttachmentEvidence{
			Address: change.Address, PreviousAddress: change.PreviousAddress, ChangeRef: change.ref,
			Actions: actions, Before: before.AttachmentSnapshot, After: after.AttachmentSnapshot,
		}
		// An attachment with an unresolved role may belong to any reviewed role.
		// Keep it visible and avoid claiming a delta against that partial baseline.
		hasUnresolvedRole := before.unresolvedRole() || after.unresolvedRole()
		if hasUnresolvedRole {
			unresolved = append(unresolved, Issue{Ref: change.ref, Reason: "an unresolved attachment role may affect other managed-policy comparisons"})
		}
		for _, role := range slices.Compact([]string{before.Role, after.Role}) {
			if role == "" && !hasUnresolvedRole {
				continue
			}
			group := roles[role]
			if group == nil {
				group = &attachedRole{ManagedPolicyReview: ManagedPolicyReview{Role: role, Outcome: newOutcome()}}
				roles[role] = group
			}
			group.Attachments = append(group.Attachments, evidence)
			if role == before.Role {
				group.before = append(group.before, group.addSide(before)...)
			}
			if role == after.Role {
				group.after = append(group.after, group.addSide(after)...)
			}
		}
	}
	for _, role := range slices.Sorted(maps.Keys(roles)) {
		group := roles[role]
		if role != "" {
			group.Issues = append(group.Issues, unresolved...)
			canCompare := len(group.Issues) == 0
			group.resolveOwner(role, inventory)
			if canCompare {
				group.compareGrants(group.before, group.after, false, "")
			}
		}
		r.ManagedPolicies = append(r.ManagedPolicies, group.ManagedPolicyReview)
		r.record(len(group.OutsideApproved) > 0, group.Issues)
	}
	for _, change := range changes {
		if change.Type == "aws_iam_policy" && !usedDocuments[change.ref] {
			r.OutsideCoverage = append(r.OutsideCoverage, Excluded{
				Address: change.Address, Ref: strings.TrimSuffix(change.ref, "/change"),
				Reason: "No managed role attachment in the plan resolved to this policy document.",
			})
		}
	}
	if len(r.ManagedPolicies) > 0 {
		if len(r.Reviews) == 0 {
			r.Scope = managedScope + " Effective AWS access depends on additional policies and controls."
		} else {
			r.Scope += " " + managedScope
		}
	}
}

func (group *attachedRole) addSide(side attachmentSide) []Permission {
	group.Issues = append(group.Issues, side.issues...)
	if group.account != "" && side.account != "" && side.account != group.account {
		group.Issues = append(group.Issues, Issue{
			Ref: side.PolicyARNRef, Reason: "this role name has managed-policy attachments in different accounts; review each account separately",
		})
	}
	if side.account != "" {
		group.account = side.account
	}
	if side.Document != nil {
		return statementGrants(side.Document.Statements)
	}
	return nil
}

func readManagedPolicy(change plannedResource) (documentSnapshot, documentSnapshot) {
	actions := supportedActions(change.resourceChange)
	readSide := func(side string) documentSnapshot {
		path := change.ref + "/" + side
		address := change.Address
		if side == "before" && change.PreviousAddress != "" {
			address = change.PreviousAddress
		}
		absent := absentOnSide(actions, side)
		attributes, snapshotIssue := snapshotValues(change.Change[side], path, absent)
		arn, arnState, arnIssue := readAttribute(change.Change, attributes, change.ref, side, "arn", absent)
		state, statements, documentIssue := readDocument(change.Change, attributes, change.ref, side, absent)
		result := documentSnapshot{
			document: ManagedDocument{
				Address: address, ARNRef: path + "/arn", PolicyRef: path + "/policy",
				Actions: actions, State: state, Statements: statements,
			},
			sourceRef: change.ref, arn: arn, arnState: arnState,
		}
		for _, issue := range []*Issue{snapshotIssue, arnIssue, documentIssue} {
			if issue != nil {
				result.issues = append(result.issues, *issue)
			}
		}
		if actions == nil {
			result.issues = append(result.issues, Issue{Ref: change.ref + "/actions", Reason: "Terraform policy actions are outside supported coverage"})
		}
		return result
	}
	before, after := readSide("before"), readSide("after")
	if withhold(before.arnState) || withhold(after.arnState) || withhold(before.document.State) || withhold(after.document.State) {
		for _, side := range []*documentSnapshot{&before, &after} {
			side.document.Statements = nil
			side.issues = append(side.issues, Issue{Ref: change.ref, Reason: "document evidence was withheld because one snapshot has sensitive or malformed metadata"})
		}
	}
	if slices.Equal(actions, []string{"no-op"}) {
		switch {
		case len(before.issues) > 0 && len(after.issues) == 0:
			after.issues = before.issues
		case len(after.issues) > 0 && len(before.issues) == 0:
			before.issues = after.issues
		case len(before.issues) == 0 && len(after.issues) == 0:
			a, b := statementGrants(before.document.Statements), statementGrants(after.document.Statements)
			if before.arn != after.arn || len(difference(a, b)) > 0 || len(difference(b, a)) > 0 {
				issue := Issue{Ref: change.ref, Reason: "Terraform no-op policy snapshots disagree on ARN or supported permissions"}
				before.issues = append(before.issues, issue)
				after.issues = append(after.issues, issue)
			}
		}
	}
	return before, after
}

func readAttachmentSide(change plannedResource, side string, actions []string) attachmentSide {
	path := change.ref + "/" + side
	absent := absentOnSide(actions, side)
	attributes, snapshotIssue := snapshotValues(change.Change[side], path, absent)
	role, roleState, roleIssue := readAttribute(change.Change, attributes, change.ref, side, "role", absent)
	arn, arnState, arnIssue := readAttribute(change.Change, attributes, change.ref, side, "policy_arn", absent)
	result := attachmentSide{
		AttachmentSnapshot: AttachmentSnapshot{Role: role, RoleRef: path + "/role", RoleState: roleState, PolicyARNRef: path + "/policy_arn", ARNState: arnState},
		arn:                arn,
	}
	for _, issue := range []*Issue{snapshotIssue, roleIssue, arnIssue} {
		if issue != nil {
			result.issues = append(result.issues, *issue)
		}
	}
	if actions == nil {
		result.issues = append(result.issues, Issue{Ref: change.ref + "/actions", Reason: "Terraform attachment actions are outside supported coverage"})
	}
	if roleState == "known" && !roleName.MatchString(role) {
		result.Role, result.RoleState = "", "invalid"
		result.issues = append(result.issues, Issue{Ref: result.RoleRef, Reason: "expected a nonempty IAM role name"})
	}
	return result
}

func absentOnSide(actions []string, side string) bool {
	return len(actions) == 1 && ((side == "before" && actions[0] == "create") || (side == "after" && actions[0] == "delete"))
}

func (side attachmentSide) unresolvedRole() bool {
	return side.RoleState != "known" && side.RoleState != "absent"
}

func (side *attachmentSide) withholdRole(ref string) {
	if side.RoleState == "known" {
		side.Role, side.RoleState = "", "withheld"
		side.issues = append(side.issues, Issue{Ref: ref, Reason: "role was withheld because the other snapshot has sensitive or malformed metadata"})
	}
}

func (side *attachmentSide) withholdARN(ref string) {
	if side.ARNState == "known" {
		side.arn, side.ARNState = "", "withheld"
		side.issues = append(side.issues, Issue{Ref: ref, Reason: "policy ARN was withheld because the other snapshot has sensitive or malformed metadata"})
	}
}

func (side *attachmentSide) link(documents map[string][]documentSnapshot, used map[string]bool) {
	if len(side.issues) > 0 || side.ARNState != "known" {
		return
	}
	if !customerPolicyARN.MatchString(side.arn) {
		side.ARNState = "unsupported"
		side.issues = append(side.issues, Issue{Ref: side.PolicyARNRef, Reason: "expected a literal customer-managed IAM policy ARN in the aws partition"})
		return
	}
	side.account = strings.SplitN(side.arn, ":", 6)[4]
	matches := documents[side.arn]
	switch len(matches) {
	case 0:
		side.issues = append(side.issues, Issue{Ref: side.PolicyARNRef, Reason: "no aws_iam_policy snapshot in the same plan phase has the same known ARN"})
	case 1:
		document := matches[0]
		used[document.sourceRef] = true
		side.Document = &document.document
		side.issues = append(side.issues, document.issues...)
	default:
		refs := make([]string, len(matches))
		for i, match := range matches {
			refs[i] = match.document.ARNRef
		}
		side.issues = append(side.issues, Issue{
			Ref: side.PolicyARNRef, Reason: fmt.Sprintf("ambiguous policy ARN match at %s", strings.Join(refs, ", ")),
		})
	}
}
