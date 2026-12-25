package identity

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// DefaultRolePattern matches the roles IAM Identity Center creates for its
// permission sets. Only Identity Center can assume them, and it sets the
// role-session-name to the signed-in user.
const DefaultRolePattern = `^AWSReservedSSO_`

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// Policy states which verified callers map to a Linux user: an assumed-role
// session in one of the allowed accounts whose role name matches the pattern.
// The zero value allows nobody.
type Policy struct {
	accounts map[string]bool
	role     *regexp.Regexp
}

// NewPolicy builds a Policy from a comma-separated list of 12-digit account ids
// and a role-name pattern. An empty pattern means DefaultRolePattern. At least
// one account is required.
func NewPolicy(accounts, rolePattern string) (Policy, error) {
	p := Policy{accounts: map[string]bool{}}
	for _, a := range strings.Split(accounts, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !accountID.MatchString(a) {
			return Policy{}, fmt.Errorf("identity: %q is not a 12-digit account id", a)
		}
		p.accounts[a] = true
	}
	if len(p.accounts) == 0 {
		return Policy{}, fmt.Errorf("identity: no allowed account configured")
	}
	if rolePattern == "" {
		rolePattern = DefaultRolePattern
	}
	re, err := regexp.Compile(rolePattern)
	if err != nil {
		return Policy{}, fmt.Errorf("identity: role pattern: %w", err)
	}
	p.role = re
	return p, nil
}

// Accounts returns the allowed account ids in sorted order, for log output.
func (p Policy) Accounts() []string {
	return slices.Sorted(maps.Keys(p.accounts))
}

// RolePattern returns the role-name pattern, for log output.
func (p Policy) RolePattern() string {
	if p.role == nil {
		return ""
	}
	return p.role.String()
}

// Map returns the Linux username for a verified caller ARN. The ARN must have
// the exact form arn:<partition>:sts::<account>:assumed-role/<role>/<session>,
// with the account and the role allowed by the policy. The session name is then
// reduced by Sanitize.
func (p Policy) Map(arn string) (string, error) {
	f := strings.Split(arn, ":")
	if len(f) != 6 || f[0] != "arn" || f[1] == "" || f[2] != "sts" || f[3] != "" {
		return "", MappingError{fmt.Sprintf("%q is not an STS session ARN", arn)}
	}
	r := strings.Split(f[5], "/")
	if len(r) != 3 || r[0] != "assumed-role" || r[1] == "" || r[2] == "" {
		return "", MappingError{fmt.Sprintf("%q is not an assumed-role session", arn)}
	}
	if !p.accounts[f[4]] {
		return "", MappingError{fmt.Sprintf("account %q is not allowed", f[4])}
	}
	if p.role == nil || !p.role.MatchString(r[1]) {
		return "", MappingError{fmt.Sprintf("role %q is not allowed", r[1])}
	}
	return Sanitize(r[2])
}
