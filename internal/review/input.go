package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

type terraformPlan struct {
	FormatVersion string            `json:"format_version"`
	PlannedValues json.RawMessage   `json:"planned_values"`
	Changes       json.RawMessage   `json:"resource_changes"`
	Complete      *bool             `json:"complete"`
	Errored       *bool             `json:"errored"`
	Deferred      []json.RawMessage `json:"deferred_changes"`
}

type resourceChange struct {
	Address         string                     `json:"address"`
	PreviousAddress string                     `json:"previous_address"`
	Mode            string                     `json:"mode"`
	Type            string                     `json:"type"`
	Change          map[string]json.RawMessage `json:"change"`
}

type inventoryFile struct {
	Workloads []inventoryEntry `json:"workloads"`
}

type inventoryEntry struct {
	Workload         string       `json:"workload"`
	Role             string       `json:"role"`
	Approved         []Permission `json:"approved"`
	ApprovedSubjects []string     `json:"approved_deployment_subjects,omitempty"`
}

var (
	formatVersion = regexp.MustCompile(`^1\.[0-9]+$`)
	roleName      = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
	workloadName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}$`)
)

func readPlan(data []byte) (terraformPlan, []resourceChange, error) {
	var plan terraformPlan
	if err := decode(data, &plan, false); err != nil {
		return plan, nil, fmt.Errorf("plan: %w", err)
	}
	if !formatVersion.MatchString(plan.FormatVersion) {
		return plan, nil, errors.New("plan: expected Terraform plan format_version 1.x")
	}
	if len(plan.Changes) == 0 {
		// Terraform omits resource_changes when there are no resource changes.
		var values map[string]json.RawMessage
		if json.Unmarshal(plan.PlannedValues, &values) != nil || values == nil {
			return plan, nil, errors.New("plan: expected resource_changes or planned_values")
		}
		return plan, nil, nil
	}
	var changes []resourceChange
	if json.Unmarshal(plan.Changes, &changes) != nil || changes == nil {
		return plan, nil, errors.New("plan: resource_changes must be an array")
	}
	for i, change := range changes {
		if change.Address == "" || change.Type == "" || (change.Mode != "managed" && change.Mode != "data") || change.Change == nil {
			return plan, nil, fmt.Errorf("plan: resource_changes[%d] requires an address, type, managed or data mode, and change object", i)
		}
		var actions []string
		if json.Unmarshal(change.Change["actions"], &actions) != nil || len(actions) == 0 {
			return plan, nil, fmt.Errorf("plan: resource_changes[%d].change.actions must be a nonempty string array", i)
		}
	}
	return plan, changes, nil
}

func readInventory(data []byte) (inventoryFile, error) {
	var entries inventoryFile
	if err := decode(data, &entries, true); err != nil {
		return entries, fmt.Errorf("inventory: %w", err)
	}
	if entries.Workloads == nil {
		return entries, errors.New("inventory: workloads must be an array")
	}
	for i, entry := range entries.Workloads {
		if !workloadName.MatchString(entry.Workload) || !roleName.MatchString(entry.Role) || entry.Approved == nil {
			return entries, fmt.Errorf("inventory: workloads[%d] requires a workload name, IAM role name, and approved array", i)
		}
		for j, permission := range entry.Approved {
			action := supportedAction(permission.Action)
			resource, err := resourceType(permission.Resource)
			if action == "" || err != nil || !compatible(action, resource) {
				return entries, fmt.Errorf("inventory: workloads[%d].approved[%d] needs a supported action and compatible S3 ARN", i, j)
			}
			entries.Workloads[i].Approved[j].Action = action
		}
		for j, subject := range entry.ApprovedSubjects {
			if !validSubject(subject, true) {
				return entries, fmt.Errorf("inventory: workloads[%d].approved_deployment_subjects[%d] needs a supported GitHub branch subject", i, j)
			}
		}
	}
	return entries, nil
}

// Reject duplicate keys before decoding. In particular, two policy keys or
// sensitivity markers must never be silently resolved by taking the last one.
func decode(data []byte, target any, strict bool) error {
	if !json.Valid(data) {
		return errors.New("invalid JSON")
	}
	if !uniqueKeys(json.NewDecoder(bytes.NewReader(data))) {
		return errors.New("duplicate JSON object key")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if decoder.Decode(target) != nil {
		return errors.New("unexpected JSON structure")
	}
	return nil
}

func uniqueKeys(decoder *json.Decoder) bool {
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		return err == io.EOF
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			key, _ := decoder.Token()
			name := key.(string)
			if seen[name] || !uniqueKeys(decoder) {
				return false
			}
			seen[name] = true
		}
		_, _ = decoder.Token()
	case json.Delim('['):
		for decoder.More() {
			if !uniqueKeys(decoder) {
				return false
			}
		}
		_, _ = decoder.Token()
	}
	return true
}
