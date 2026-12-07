package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	githubIssuer = "token.actions.githubusercontent.com"
	stsAudience  = "sts.amazonaws.com"
	webIdentity  = "sts:AssumeRoleWithWebIdentity"
)

type TrustStatement struct {
	Pointer     string   `json:"pointer"`
	Issuer      string   `json:"issuer"`
	Audience    string   `json:"audience"`
	AudienceRef string   `json:"audience_ref"`
	SubjectRef  string   `json:"subject_ref"`
	Subjects    []string `json:"subjects"`
}

var (
	githubProvider   = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:oidc-provider/token\.actions\.githubusercontent\.com$`)
	legacyRepo       = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	immutableRepo    = regexp.MustCompile(`^[A-Za-z0-9-]+@[1-9][0-9]*/[A-Za-z0-9._-]+@[1-9][0-9]*$`)
	branchCharacters = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

func validSubject(subject string, allowWildcard bool) bool {
	remainder, ok := strings.CutPrefix(subject, "repo:")
	if !ok {
		return false
	}
	repo, branch, ok := strings.Cut(remainder, ":ref:refs/heads/")
	if !ok || (!legacyRepo.MatchString(repo) && !immutableRepo.MatchString(repo)) {
		return false
	}
	if allowWildcard && branch == "*" {
		return true
	}
	if !branchCharacters.MatchString(branch) || strings.Contains(branch, "..") ||
		strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".") || branch == "HEAD" {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func parseTrustPolicy(document string) ([]TrustStatement, string, *Issue) {
	var policy map[string]json.RawMessage
	if err := decode([]byte(document), &policy, false); err != nil {
		return nil, "", &Issue{Ref: "#", Reason: "trust document: " + err.Error()}
	}
	if policy == nil || hasUnsupportedField(policy, "Version", "Id", "Statement") {
		return nil, "", &Issue{Ref: "#", Reason: "trust document requires an object with supported policy fields"}
	}
	var version string
	if json.Unmarshal(policy["Version"], &version) != nil || version != "2012-10-17" {
		return nil, "", &Issue{Ref: "#/Version", Reason: "trust document version must be 2012-10-17"}
	}
	if id, present := policy["Id"]; present && !isJSONString(id) {
		return nil, "", &Issue{Ref: "#/Id", Reason: "trust document Id must be a string"}
	}
	raw := bytes.TrimSpace(policy["Statement"])
	var statements []json.RawMessage
	object := len(raw) > 0 && raw[0] == '{'
	if object {
		statements = []json.RawMessage{raw}
	} else if json.Unmarshal(raw, &statements) != nil || statements == nil {
		return nil, "", &Issue{Ref: "#/Statement", Reason: "Statement must be an object or array"}
	}
	var result []TrustStatement
	var provider string
	for i, raw := range statements {
		pointer := "#/Statement"
		if !object {
			pointer = fmt.Sprintf("#/Statement/%d", i)
		}
		statement, principal, issue := parseTrustStatement(raw, pointer)
		if issue != nil {
			return nil, "", issue
		}
		if provider != "" && principal != provider {
			return nil, "", &Issue{Ref: pointer + "/Principal/Federated", Reason: "trust statements must reference the same GitHub OIDC provider"}
		}
		provider = principal
		result = append(result, statement)
	}
	return result, provider, nil
}

func parseTrustStatement(raw json.RawMessage, pointer string) (TrustStatement, string, *Issue) {
	result := TrustStatement{Pointer: pointer, Issuer: "https://" + githubIssuer, Audience: stsAudience}
	fail := func(field, reason string) (TrustStatement, string, *Issue) {
		return result, "", &Issue{Ref: pointer + field, Reason: reason}
	}
	var statement map[string]json.RawMessage
	if json.Unmarshal(raw, &statement) != nil || statement == nil {
		return fail("", "trust statement must be an object")
	}
	for _, field := range []string{"NotPrincipal", "NotAction", "Resource", "NotResource"} {
		if _, ok := statement[field]; ok {
			return fail("/"+field, field+" is unsupported in a GitHub OIDC trust statement")
		}
	}
	if hasUnsupportedField(statement, "Sid", "Effect", "Action", "Principal", "Condition") {
		return fail("", "trust statement has an unsupported field")
	}
	if sid, present := statement["Sid"]; present && !isJSONString(sid) {
		return fail("/Sid", "Sid must be a string")
	}
	var effect string
	_ = json.Unmarshal(statement["Effect"], &effect)
	if effect != "Allow" {
		return fail("/Effect", "only Allow trust statements are supported")
	}
	actions, ok := stringList(statement["Action"])
	if !ok || slices.ContainsFunc(actions, func(action string) bool { return action != webIdentity }) {
		return fail("/Action", "expected only sts:AssumeRoleWithWebIdentity")
	}
	var principal map[string]json.RawMessage
	if json.Unmarshal(statement["Principal"], &principal) != nil || len(principal) != 1 || principal["Federated"] == nil {
		return fail("/Principal", "expected only a Federated GitHub Actions OIDC provider")
	}
	providers, ok := stringList(principal["Federated"])
	if !ok || len(providers) != 1 || !githubProvider.MatchString(providers[0]) {
		return fail("/Principal/Federated", "expected one literal commercial AWS GitHub Actions OIDC provider ARN")
	}
	var conditions map[string]json.RawMessage
	if json.Unmarshal(statement["Condition"], &conditions) != nil || len(conditions) == 0 {
		return fail("/Condition", "expected explicit GitHub audience and subject conditions")
	}
	if hasUnsupportedField(conditions, "StringEquals", "StringLike") {
		return fail("/Condition", "unsupported condition operator. Expected StringEquals or StringLike")
	}
	for _, operator := range []string{"StringEquals", "StringLike"} {
		rawClaims, ok := conditions[operator]
		if !ok {
			continue
		}
		path := "/Condition/" + operator
		var claims map[string]json.RawMessage
		if json.Unmarshal(rawClaims, &claims) != nil || len(claims) == 0 ||
			hasUnsupportedField(claims, githubIssuer+":aud", githubIssuer+":sub") {
			return fail(path, "expected only canonical GitHub aud and sub condition keys")
		}
		if aud, exists := claims[githubIssuer+":aud"]; exists {
			values, ok := stringList(aud)
			if result.AudienceRef != "" || !ok || slices.ContainsFunc(values, func(value string) bool { return value != stsAudience }) {
				return fail(path+"/"+githubIssuer+":aud", "expected one audience condition matching only sts.amazonaws.com")
			}
			result.AudienceRef = pointer + path + "/" + githubIssuer + ":aud"
		}
		if sub, exists := claims[githubIssuer+":sub"]; exists {
			values, ok := stringList(sub)
			if result.SubjectRef != "" || !ok || slices.ContainsFunc(values, func(value string) bool { return !validSubject(value, operator == "StringLike") }) {
				return fail(path+"/"+githubIssuer+":sub", "expected one supported GitHub branch subject condition")
			}
			result.SubjectRef = pointer + path + "/" + githubIssuer + ":sub"
			result.Subjects = values
		}
	}
	if result.AudienceRef == "" || result.SubjectRef == "" {
		return fail("/Condition", "both the GitHub aud and sub conditions are required")
	}
	return result, providers[0], nil
}
