package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	ExitClean      = 0
	ExitOutside    = 1
	ExitIncomplete = 2
)

const supportedScope = "Per managed aws_iam_role_policy and role, for supported S3 Allow statements. Effective AWS access depends on additional policies and controls."

type Report struct {
	SchemaVersion   int            `json:"schema_version"`
	Status          string         `json:"status"`
	Scope           string         `json:"scope"`
	OutsideApproved bool           `json:"outside_approved"`
	Reviews         []PolicyReview `json:"reviews"`
	OutsideCoverage []Excluded     `json:"outside_coverage"`
	Issues          []Issue        `json:"issues"`
}

type PolicyReview struct {
	Address         string             `json:"address"`
	PreviousAddress string             `json:"previous_address,omitempty"`
	ChangeRef       string             `json:"change_ref"`
	Actions         []string           `json:"terraform_actions"`
	Role            string             `json:"role,omitempty"`
	Before          Snapshot           `json:"before"`
	After           Snapshot           `json:"after"`
	Inventory       *InventoryEvidence `json:"inventory,omitempty"`
	Coverage        string             `json:"coverage"`
	PolicyChange    string             `json:"policy_change"`
	Intent          string             `json:"intent"`
	Added           []ScopeDelta       `json:"added"`
	Removed         []ScopeDelta       `json:"removed"`
	OutsideApproved []ScopeDelta       `json:"outside_approved"`
	Issues          []Issue            `json:"issues"`
}

type Snapshot struct {
	Role        string      `json:"role,omitempty"`
	RoleRef     string      `json:"role_ref"`
	RoleState   string      `json:"role_state"`
	PolicyRef   string      `json:"policy_ref"`
	PolicyState string      `json:"policy_state"`
	Statements  []Statement `json:"statements,omitempty"`
}

type InventoryEvidence struct {
	Ref      string       `json:"ref"`
	Workload string       `json:"workload"`
	Approved []Permission `json:"approved"`
}

type Excluded struct {
	Address string `json:"address"`
	Ref     string `json:"ref"`
	Reason  string `json:"reason"`
}

type Issue struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason"`
}

func Invalid(reason string) Report {
	report := newReport()
	report.Status = "invalid"
	report.Issues = append(report.Issues, Issue{Reason: reason})
	return report
}

func newReport() Report {
	return Report{
		SchemaVersion: 1, Status: "complete", Scope: supportedScope,
		Reviews: []PolicyReview{}, OutsideCoverage: []Excluded{}, Issues: []Issue{},
	}
}

func (r Report) ExitCode() int {
	if r.Status != "complete" {
		return ExitIncomplete
	}
	if r.OutsideApproved {
		return ExitOutside
	}
	return ExitClean
}

func Analyze(planData, inventoryData []byte) Report {
	plan, changes, err := readPlan(planData)
	if err != nil {
		return Invalid(err.Error())
	}
	inventory, err := readInventory(inventoryData)
	if err != nil {
		return Invalid(err.Error())
	}
	report := newReport()
	if plan.Errored != nil && *plan.Errored {
		return Invalid("Terraform marked this plan as errored")
	}
	if plan.Complete != nil && !*plan.Complete {
		report.Issues = append(report.Issues, Issue{Ref: "plan#/complete", Reason: "Terraform marked the plan incomplete"})
	}
	if len(plan.Deferred) > 0 {
		report.Issues = append(report.Issues, Issue{Ref: "plan#/deferred_changes", Reason: "Terraform deferred one or more resource changes"})
	}
	if len(report.Issues) > 0 {
		report.Status = "incomplete"
	}
	for i, change := range changes {
		ref := fmt.Sprintf("plan#/resource_changes/%d", i)
		if change.Mode != "managed" || change.Type != "aws_iam_role_policy" {
			report.OutsideCoverage = append(report.OutsideCoverage, Excluded{
				Address: change.Address, Ref: ref,
				Reason: "Outside supported resource coverage. This does not affect a comparison of the listed inline policies.",
			})
			continue
		}
		for _, result := range reviewChange(change, ref, inventory) {
			report.Reviews = append(report.Reviews, result)
			if len(result.OutsideApproved) > 0 {
				report.OutsideApproved = true
			}
			if len(result.Issues) > 0 {
				report.Status = "incomplete"
			}
		}
	}
	return report
}

func reviewChange(change resourceChange, ref string, inventory inventoryFile) []PolicyReview {
	ref += "/change"
	base := PolicyReview{
		Address: change.Address, PreviousAddress: change.PreviousAddress, ChangeRef: ref,
		Coverage: "incomplete", PolicyChange: "unknown", Intent: "unknown",
		Added: []ScopeDelta{}, Removed: []ScopeDelta{}, OutsideApproved: []ScopeDelta{}, Issues: []Issue{},
	}
	var actions []string
	_ = json.Unmarshal(change.Change["actions"], &actions)
	switch {
	case len(actions) == 1 && slices.Contains([]string{"create", "delete", "update", "no-op"}, actions[0]),
		slices.Equal(actions, []string{"create", "delete"}),
		slices.Equal(actions, []string{"delete", "create"}):
		base.Actions = actions
	default:
		base.Issues = append(base.Issues, Issue{Ref: ref + "/actions", Reason: "Terraform actions are outside supported coverage"})
		base.Before = snapshotRefs(ref, "before", "unreviewed")
		base.After = snapshotRefs(ref, "after", "unreviewed")
		return []PolicyReview{base}
	}
	before, beforeIssues := readSnapshot(change.Change, ref, "before", actions[0] == "create" && len(actions) == 1)
	after, afterIssues := readSnapshot(change.Change, ref, "after", actions[0] == "delete" && len(actions) == 1)
	// Withhold comparisons across redaction markers even if one side has the
	// same values without a marker. Retain the evidence locations and states.
	withholdRole := withhold(before.RoleState) || withhold(after.RoleState)
	withholdPolicy := withhold(before.PolicyState) || withhold(after.PolicyState)
	if withholdRole {
		before.Role, after.Role = "", ""
	}
	if withholdRole || withholdPolicy {
		before.Statements, after.Statements = nil, nil
	}
	base.Before, base.After = before, after
	if !roleResolved(before) || !roleResolved(after) {
		base.Issues = append(base.Issues, beforeIssues...)
		base.Issues = append(base.Issues, afterIssues...)
		return []PolicyReview{base}
	}
	roles := []string{before.Role}
	if before.Role == "" {
		roles = []string{after.Role}
	} else if after.Role != "" && after.Role != before.Role {
		if actions[0] == "no-op" {
			base.Issues = append(base.Issues, Issue{Ref: ref, Reason: "Terraform no-op snapshots have different roles"})
			return []PolicyReview{base}
		}
		roles = append(roles, after.Role)
	}
	results := make([]PolicyReview, 0, len(roles))
	for _, role := range roles {
		result := base
		result.Role = role
		if role == before.Role || withholdPolicy {
			result.Issues = append(result.Issues, beforeIssues...)
		}
		if role == after.Role || withholdPolicy {
			result.Issues = append(result.Issues, afterIssues...)
		}
		compareRole(&result, inventory)
		results = append(results, result)
	}
	return results
}

func compareRole(result *PolicyReview, inventory inventoryFile) {
	canCompare := len(result.Issues) == 0
	result.Inventory = resolveOwner(result, inventory)
	if !canCompare {
		return
	}
	before := grantsForRole(result.Before, result.Role)
	after := grantsForRole(result.After, result.Role)
	added, removed := difference(after, before), difference(before, after)
	if result.Actions[0] == "no-op" && (len(added) > 0 || len(removed) > 0) {
		result.Issues = append(result.Issues, Issue{Ref: result.ChangeRef, Reason: "Terraform no-op snapshots have different supported permissions"})
		return
	}
	result.Coverage = "policy_delta"
	result.Added, result.Removed = added, removed
	switch {
	case len(added) > 0 && len(removed) > 0:
		result.PolicyChange = "widened_and_narrowed"
	case len(added) > 0:
		result.PolicyChange = "widened"
	case len(removed) > 0:
		result.PolicyChange = "narrowed"
	default:
		result.PolicyChange = "unchanged"
	}
	if len(added) == 0 {
		result.Intent = "not_applicable"
	}
	if result.Inventory == nil {
		return
	}
	result.Coverage = "policy_delta_and_intent"
	if len(added) == 0 {
		return
	}
	previousOrApproved := append(slices.Clone(before), result.Inventory.Approved...)
	result.OutsideApproved = difference(after, previousOrApproved)
	if len(result.OutsideApproved) > 0 {
		result.Intent = "outside_approved"
	} else {
		result.Intent = "within_approved"
	}
}

func grantsForRole(side Snapshot, role string) []Permission {
	var grants []Permission
	if side.Role == role {
		for _, statement := range side.Statements {
			grants = append(grants, statement.Grants...)
		}
	}
	return grants
}

func resolveOwner(result *PolicyReview, inventory inventoryFile) *InventoryEvidence {
	var matches []string
	var owner *InventoryEvidence
	for i, entry := range inventory.Workloads {
		if entry.Role == result.Role {
			ref := fmt.Sprintf("inventory#/workloads/%d", i)
			matches = append(matches, ref)
			owner = &InventoryEvidence{Ref: ref, Workload: entry.Workload, Approved: entry.Approved}
		}
	}
	switch len(matches) {
	case 0:
		result.Issues = append(result.Issues, Issue{Ref: "inventory#/workloads", Reason: "missing workload mapping for this role"})
	case 1:
		return owner
	default:
		result.Issues = append(result.Issues, Issue{
			Ref: "inventory#/workloads", Reason: "ambiguous role mapping at " + strings.Join(matches, ", "),
		})
	}
	return nil
}

func roleResolved(side Snapshot) bool {
	return side.RoleState == "known" || side.RoleState == "absent"
}

func withhold(state string) bool {
	return state == "sensitive" || state == "invalid_metadata"
}

func snapshotRefs(ref, side, state string) Snapshot {
	return Snapshot{
		RoleRef: ref + "/" + side + "/role", PolicyRef: ref + "/" + side + "/policy",
		RoleState: state, PolicyState: state,
	}
}

func readSnapshot(change map[string]json.RawMessage, ref, side string, expectAbsent bool) (Snapshot, []Issue) {
	snapshot := snapshotRefs(ref, side, "missing")
	var issues []Issue
	raw := change[side]
	var attributes map[string]json.RawMessage
	attributeError := json.Unmarshal(raw, &attributes)
	role, roleState, roleIssue := readAttribute(change, attributes, ref, side, "role", expectAbsent)
	policy, policyState, policyIssue := readAttribute(change, attributes, ref, side, "policy", expectAbsent)
	snapshot.Role, snapshot.RoleState, snapshot.PolicyState = role, roleState, policyState
	if roleIssue != nil {
		issues = append(issues, *roleIssue)
	}
	if policyIssue != nil {
		issues = append(issues, *policyIssue)
	}
	if (len(raw) > 0 && attributeError != nil) || (expectAbsent && attributes != nil) {
		issues = append(issues, Issue{Ref: ref + "/" + side, Reason: "snapshot is inconsistent with Terraform actions or is malformed"})
		if !withhold(snapshot.RoleState) {
			snapshot.Role, snapshot.RoleState = "", "invalid"
		}
	}
	if roleState == "known" && !roleName.MatchString(role) {
		snapshot.Role, snapshot.RoleState = "", "invalid"
		issues = append(issues, Issue{Ref: snapshot.RoleRef, Reason: "expected a nonempty IAM role name"})
	}
	if policyState == "known" {
		statements, issue := parsePolicy(policy)
		switch {
		case issue != nil:
			snapshot.PolicyState = "unsupported"
			issues = append(issues, Issue{Ref: snapshot.PolicyRef + issue.Ref, Reason: issue.Reason})
		case len(statements) == 0:
			snapshot.PolicyState = "empty"
		default:
			snapshot.Statements = statements
		}
	}
	return snapshot, issues
}

func readAttribute(change, attributes map[string]json.RawMessage, ref, side, field string, expectAbsent bool) (string, string, *Issue) {
	valueRef := ref + "/" + side + "/" + field
	for _, state := range []string{"sensitive", "unknown"} {
		if state == "unknown" && side == "before" {
			continue
		}
		key := side + "_" + state
		set, valid := marked(change[key], field)
		if !valid {
			return "", "invalid_metadata", &Issue{Ref: ref + "/" + key, Reason: "malformed Terraform metadata for " + field}
		}
		if set {
			reason := field + " is unknown at plan time"
			if state == "sensitive" {
				reason = field + " is marked sensitive and was withheld"
			}
			return "", state, &Issue{Ref: ref + "/" + key, Reason: reason}
		}
	}
	if expectAbsent && isNull(change[side]) {
		return "", "absent", nil
	}
	raw := attributes[field]
	switch {
	case len(raw) == 0:
		return "", "missing", &Issue{Ref: valueRef, Reason: field + " is missing from the snapshot"}
	case isNull(raw):
		return "", "null", &Issue{Ref: valueRef, Reason: field + " is null"}
	case !isJSONString(raw):
		return "", "invalid", &Issue{Ref: valueRef, Reason: field + " must be a JSON string"}
	}
	var value string
	_ = json.Unmarshal(raw, &value)
	return value, "known", nil
}

func marked(raw json.RawMessage, field string) (bool, bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false, false
	}
	switch string(bytes.TrimSpace(fields[field])) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	default:
		return false, false
	}
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}
