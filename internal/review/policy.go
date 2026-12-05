package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type Permission struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

type Statement struct {
	Pointer string       `json:"pointer"`
	Grants  []Permission `json:"grants"`
}

type ScopeDelta struct {
	Permission
	Except []string `json:"except,omitempty"`
}

type s3Resource int

const (
	bucketResource s3Resource = iota + 1
	objectResource
)

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	objectKey  = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

func supportedAction(value string) string {
	for _, char := range value {
		if char > 127 {
			return ""
		}
	}
	switch strings.ToLower(value) {
	case "s3:getobject":
		return "s3:GetObject"
	case "s3:listbucket":
		return "s3:ListBucket"
	default:
		return ""
	}
}

func resourceType(arn string) (s3Resource, error) {
	suffix, ok := strings.CutPrefix(arn, "arn:aws:s3:::")
	if !ok {
		return 0, fmt.Errorf("expected a standard AWS S3 bucket or object ARN")
	}
	if strings.Contains(arn, "${") {
		return 0, fmt.Errorf("policy variables are unsupported")
	}
	bucket, key, hasKey := strings.Cut(suffix, "/")
	if strings.ContainsAny(bucket, "*?") {
		return 0, fmt.Errorf("bucket wildcards are unsupported")
	}
	if !bucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		return 0, fmt.Errorf("unsupported S3 bucket name")
	}
	if !hasKey {
		return bucketResource, nil
	}
	if key == "*" {
		return objectResource, nil
	}
	if strings.ContainsAny(key, "*?") {
		if !strings.HasSuffix(key, "/*") || strings.ContainsAny(strings.TrimSuffix(key, "*"), "*?") {
			return 0, fmt.Errorf("only a terminal wildcard after a slash is supported in an object ARN")
		}
		key = strings.TrimSuffix(key, "*")
	}
	if !objectKey.MatchString(key) {
		return 0, fmt.Errorf("unsupported S3 object key")
	}
	return objectResource, nil
}

func compatible(action string, resource s3Resource) bool {
	return (action == "s3:GetObject" && resource == objectResource) ||
		(action == "s3:ListBucket" && resource == bucketResource)
}

func parsePolicy(document string) ([]Statement, *Issue) {
	var policy map[string]json.RawMessage
	if err := decode([]byte(document), &policy, false); err != nil {
		return nil, &Issue{Ref: "#", Reason: "policy document: " + err.Error()}
	}
	if policy == nil {
		return nil, &Issue{Ref: "#", Reason: "policy document must be an object"}
	}
	if hasUnsupportedField(policy, "Version", "Id", "Statement") {
		return nil, &Issue{Ref: "#", Reason: "policy has an unsupported top-level field"}
	}
	var version string
	if json.Unmarshal(policy["Version"], &version) != nil || version != "2012-10-17" {
		return nil, &Issue{Ref: "#/Version", Reason: "policy version must be 2012-10-17"}
	}
	if id, present := policy["Id"]; present && !isJSONString(id) {
		return nil, &Issue{Ref: "#/Id", Reason: "policy Id must be a string"}
	}
	raw := bytes.TrimSpace(policy["Statement"])
	var statements []json.RawMessage
	var objectForm bool
	switch {
	case len(raw) > 0 && raw[0] == '{':
		statements, objectForm = []json.RawMessage{raw}, true
	case json.Unmarshal(raw, &statements) != nil || statements == nil:
		return nil, &Issue{Ref: "#/Statement", Reason: "Statement must be an object or array"}
	}
	parsed := make([]Statement, 0, len(statements))
	for i, statement := range statements {
		pointer := "#/Statement"
		if !objectForm {
			pointer = fmt.Sprintf("%s/%d", pointer, i)
		}
		grants, issue := parseStatement(statement, pointer)
		if issue != nil {
			return nil, issue
		}
		parsed = append(parsed, Statement{Pointer: pointer, Grants: grants})
	}
	return parsed, nil
}

func parseStatement(raw json.RawMessage, pointer string) ([]Permission, *Issue) {
	problem := func(field, reason string) ([]Permission, *Issue) {
		return nil, &Issue{Ref: pointer + field, Reason: reason}
	}
	var statement map[string]json.RawMessage
	if json.Unmarshal(raw, &statement) != nil || statement == nil {
		return problem("", "statement must be an object")
	}
	for _, field := range []string{"Condition", "NotAction", "NotResource", "Principal", "NotPrincipal"} {
		if _, present := statement[field]; present {
			return problem("/"+field, field+" is unsupported")
		}
	}
	if hasUnsupportedField(statement, "Sid", "Effect", "Action", "Resource") {
		return problem("", "statement has an unsupported field")
	}
	var effect string
	_ = json.Unmarshal(statement["Effect"], &effect)
	if effect == "Deny" {
		return problem("/Effect", "Deny statements are unsupported")
	}
	if effect != "Allow" {
		return problem("/Effect", "only Allow statements are supported")
	}
	if sid, present := statement["Sid"]; present && !isJSONString(sid) {
		return problem("/Sid", "Sid must be a string")
	}
	actions, ok := stringList(statement["Action"])
	if !ok {
		return problem("/Action", "Action must be a string or a nonempty string array")
	}
	for i, value := range actions {
		if strings.ContainsAny(value, "*?") {
			return problem("/Action", "action wildcards are unsupported")
		}
		actions[i] = supportedAction(value)
		if actions[i] == "" {
			return problem("/Action", "action is outside supported coverage")
		}
	}
	resources, ok := stringList(statement["Resource"])
	if !ok {
		return problem("/Resource", "Resource must be a string or a nonempty string array")
	}
	var grants []Permission
	matchedActions := map[string]bool{}
	for _, arn := range resources {
		if arn == "*" {
			return problem("/Resource", "global resource wildcard is unsupported")
		}
		kind, err := resourceType(arn)
		if err != nil {
			return problem("/Resource", err.Error())
		}
		matchedResource := false
		for _, action := range actions {
			if compatible(action, kind) {
				matchedActions[action], matchedResource = true, true
				grants = append(grants, Permission{Action: action, Resource: arn})
			}
		}
		if !matchedResource {
			return problem("/Resource", "S3 ARN has no compatible action in the statement")
		}
	}
	for _, action := range actions {
		if !matchedActions[action] {
			return problem("/Action", "S3 action has no compatible ARN in the statement")
		}
	}
	return sortedPermissions(grants), nil
}

func hasUnsupportedField(object map[string]json.RawMessage, allowed ...string) bool {
	for key := range object {
		if !slices.Contains(allowed, key) {
			return true
		}
	}
	return false
}

func isJSONString(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '"'
}

func stringList(raw json.RawMessage) ([]string, bool) {
	if isJSONString(raw) {
		var value string
		_ = json.Unmarshal(raw, &value)
		return []string{value}, value != ""
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || len(items) == 0 {
		return nil, false
	}
	values := make([]string, len(items))
	for i, item := range items {
		if !isJSONString(item) || json.Unmarshal(item, &values[i]) != nil || values[i] == "" {
			return nil, false
		}
	}
	return values, true
}

func sortedPermissions(permissions []Permission) []Permission {
	slices.SortFunc(permissions, func(a, b Permission) int {
		if a.Action != b.Action {
			return strings.Compare(a.Action, b.Action)
		}
		return strings.Compare(a.Resource, b.Resource)
	})
	return slices.Compact(permissions)
}

func coveredBy(permission, covering Permission) bool {
	if permission.Action != covering.Action {
		return false
	}
	prefix, wildcard := strings.CutSuffix(covering.Resource, "*")
	return permission.Resource == covering.Resource || (wildcard && strings.HasPrefix(permission.Resource, prefix))
}

func maximal(permissions []Permission) []Permission {
	unique := sortedPermissions(slices.Clone(permissions))
	result := make([]Permission, 0, len(unique))
	for i, permission := range unique {
		shadowed := false
		for j, other := range unique {
			if i != j && coveredBy(permission, other) {
				shadowed = true
				break
			}
		}
		if !shadowed {
			result = append(result, permission)
		}
	}
	return result
}

// The supported scopes are disjoint or nested. Represent a difference as a
// containing scope minus the maximal previously covered scopes inside it.
func difference(allow, subtract []Permission) []ScopeDelta {
	deltas := []ScopeDelta{}
	for _, permission := range maximal(allow) {
		var exclusions []Permission
		covered := false
		for _, other := range subtract {
			if coveredBy(permission, other) {
				covered = true
				break
			}
			if coveredBy(other, permission) {
				exclusions = append(exclusions, other)
			}
		}
		if !covered {
			delta := ScopeDelta{Permission: permission}
			for _, exclusion := range maximal(exclusions) {
				delta.Except = append(delta.Except, exclusion.Resource)
			}
			deltas = append(deltas, delta)
		}
	}
	return deltas
}
