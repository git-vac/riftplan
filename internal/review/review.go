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
	SchemaVersion   int                   `json:"schema_version"`
	Status          string                `json:"status"`
	Scope           string                `json:"scope"`
	OutsideApproved bool                  `json:"outside_approved"`
	Reviews         []PolicyReview        `json:"reviews"`
	ManagedPolicies []ManagedPolicyReview `json:"managed_policy_reviews,omitempty"`
	TrustReviews    []TrustReview         `json:"trust_reviews,omitempty"`
	OutsideCoverage []Excluded            `json:"outside_coverage"`
	Issues          []Issue               `json:"issues"`
}

type PolicyReview struct {
	Address         string   `json:"address"`
	PreviousAddress string   `json:"previous_address,omitempty"`
	ChangeRef       string   `json:"change_ref"`
	Actions         []string `json:"terraform_actions"`
	Role            string   `json:"role,omitempty"`
	Before          Snapshot `json:"before"`
	After           Snapshot `json:"after"`
	Outcome
}

type Outcome struct {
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
	var managed, trust []plannedResource
	for i, change := range changes {
		ref := fmt.Sprintf("plan#/resource_changes/%d", i)
		switch {
		case change.Mode == "managed" && change.Type == "aws_iam_role_policy":
			for _, result := range reviewChange(change, ref, inventory) {
				report.Reviews = append(report.Reviews, result)
				report.record(len(result.OutsideApproved) > 0, result.Issues)
			}
		case change.Mode == "managed" && (change.Type == "aws_iam_policy" || change.Type == "aws_iam_role_policy_attachment"):
			managed = append(managed, plannedResource{resourceChange: change, ref: ref + "/change"})
		case change.Mode == "managed" && change.Type == "aws_iam_role":
			trust = append(trust, plannedResource{resourceChange: change, ref: ref + "/change"})
		default:
			report.OutsideCoverage = append(report.OutsideCoverage, Excluded{
				Address: change.Address, Ref: ref,
				Reason: "Outside supported resource coverage. This does not affect a comparison of the listed inline policies.",
			})
		}
	}
	report.reviewManaged(managed, inventory)
	report.reviewTrust(trust, inventory)
	return report
}

func (r *Report) record(outside bool, issues []Issue) {
	r.OutsideApproved = r.OutsideApproved || outside
	if len(issues) > 0 {
		r.Status = "incomplete"
	}
}

func newOutcome() Outcome {
	return Outcome{
		Coverage: "incomplete", PolicyChange: "unknown", Intent: "unknown",
		Added: []ScopeDelta{}, Removed: []ScopeDelta{}, OutsideApproved: []ScopeDelta{}, Issues: []Issue{},
	}
}

func reviewChange(change resourceChange, ref string, inventory inventoryFile) []PolicyReview {
	ref += "/change"
	base := PolicyReview{
		Address: change.Address, PreviousAddress: change.PreviousAddress, ChangeRef: ref,
		Outcome: newOutcome(),
	}
	actions := supportedActions(change)
	if actions == nil {
		base.Issues = append(base.Issues, Issue{Ref: ref + "/actions", Reason: "Terraform actions are outside supported coverage"})
		base.Before = snapshotRefs(ref, "before", "unreviewed")
		base.After = snapshotRefs(ref, "after", "unreviewed")
		return []PolicyReview{base}
	}
	base.Actions = actions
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
	result.resolveOwner(result.Role, inventory)
	if !canCompare {
		return
	}
	before := grantsForRole(result.Before, result.Role)
	after := grantsForRole(result.After, result.Role)
	result.compareGrants(before, after, result.Actions[0] == "no-op", result.ChangeRef)
}

func (result *Outcome) compareGrants(before, after []Permission, noOp bool, ref string) {
	added, removed := difference(after, before), difference(before, after)
	if noOp && (len(added) > 0 || len(removed) > 0) {
		result.Issues = append(result.Issues, Issue{Ref: ref, Reason: "Terraform no-op snapshots have different supported permissions"})
		return
	}
	result.Coverage = "policy_delta"
	result.Added, result.Removed = added, removed
	result.PolicyChange = classifyChange(len(added), len(removed))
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

func classifyChange(added, removed int) string {
	switch {
	case added > 0 && removed > 0:
		return "widened_and_narrowed"
	case added > 0:
		return "widened"
	case removed > 0:
		return "narrowed"
	default:
		return "unchanged"
	}
}

func grantsForRole(side Snapshot, role string) []Permission {
	if side.Role == role {
		return statementGrants(side.Statements)
	}
	return nil
}

func statementGrants(statements []Statement) []Permission {
	var grants []Permission
	for _, statement := range statements {
		grants = append(grants, statement.Grants...)
	}
	return grants
}

func (result *Outcome) resolveOwner(role string, inventory inventoryFile) {
	entry, ref, issue := findOwner(role, inventory)
	if issue != nil {
		result.Issues = append(result.Issues, *issue)
		return
	}
	result.Inventory = &InventoryEvidence{Ref: ref, Workload: entry.Workload, Approved: entry.Approved}
}

func findOwner(role string, inventory inventoryFile) (*inventoryEntry, string, *Issue) {
	var matches []string
	var owner *inventoryEntry
	for i, entry := range inventory.Workloads {
		if entry.Role == role {
			ref := fmt.Sprintf("inventory#/workloads/%d", i)
			matches = append(matches, ref)
			owner = &inventory.Workloads[i]
		}
	}
	switch len(matches) {
	case 0:
		return nil, "", &Issue{Ref: "inventory#/workloads", Reason: "missing workload mapping for this role"}
	case 1:
		return owner, matches[0], nil
	default:
		return nil, "", &Issue{
			Ref: "inventory#/workloads", Reason: "ambiguous role mapping at " + strings.Join(matches, ", "),
		}
	}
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
	attributes, snapshotIssue := snapshotValues(change[side], ref+"/"+side, expectAbsent)
	role, roleState, roleIssue := readAttribute(change, attributes, ref, side, "role", expectAbsent)
	policyState, statements, policyIssue := readDocument(change, attributes, ref, side, expectAbsent)
	snapshot.Role, snapshot.RoleState, snapshot.PolicyState, snapshot.Statements = role, roleState, policyState, statements
	if roleIssue != nil {
		issues = append(issues, *roleIssue)
	}
	if policyIssue != nil {
		issues = append(issues, *policyIssue)
	}
	if snapshotIssue != nil {
		issues = append(issues, *snapshotIssue)
		if !withhold(snapshot.RoleState) {
			snapshot.Role, snapshot.RoleState = "", "invalid"
		}
	}
	if roleState == "known" && !roleName.MatchString(role) {
		snapshot.Role, snapshot.RoleState = "", "invalid"
		issues = append(issues, Issue{Ref: snapshot.RoleRef, Reason: "expected a nonempty IAM role name"})
	}
	return snapshot, issues
}

func supportedActions(change resourceChange) []string {
	var actions []string
	_ = json.Unmarshal(change.Change["actions"], &actions)
	switch {
	case len(actions) == 1 && slices.Contains([]string{"create", "delete", "update", "no-op"}, actions[0]),
		slices.Equal(actions, []string{"create", "delete"}),
		slices.Equal(actions, []string{"delete", "create"}):
		return actions
	default:
		return nil
	}
}

func snapshotValues(raw json.RawMessage, ref string, expectAbsent bool) (map[string]json.RawMessage, *Issue) {
	var attributes map[string]json.RawMessage
	err := json.Unmarshal(raw, &attributes)
	if (len(raw) > 0 && err != nil) || (expectAbsent && attributes != nil) {
		return attributes, &Issue{Ref: ref, Reason: "snapshot is inconsistent with Terraform actions or is malformed"}
	}
	return attributes, nil
}

func readDocument(change, attributes map[string]json.RawMessage, ref, side string, expectAbsent bool) (string, []Statement, *Issue) {
	document, state, issue := readAttribute(change, attributes, ref, side, "policy", expectAbsent)
	if state != "known" {
		return state, nil, issue
	}
	statements, issue := parsePolicy(document)
	if issue != nil {
		issue.Ref = ref + "/" + side + "/policy" + issue.Ref
		return "unsupported", nil, issue
	}
	if len(statements) == 0 {
		return "empty", nil, nil
	}
	return state, statements, nil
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
