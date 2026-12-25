package identity

import "testing"

func testPolicy(t *testing.T) Policy {
	t.Helper()
	p, err := NewPolicy("123456789012, 210987654321", "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicy_MapAccepts(t *testing.T) {
	p := testPolicy(t)
	cases := map[string]string{
		"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_abc/alice@example.com": "alice",
		"arn:aws:sts::210987654321:assumed-role/AWSReservedSSO_PowerUserAccess_x/DL6544-A@example.com":    "dl6544-a",
		"arn:aws-us-gov:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnly_1/bob":                     "bob",
	}
	for arn, want := range cases {
		got, err := p.Map(arn)
		if err != nil {
			t.Errorf("Map(%q) unexpected error: %v", arn, err)
			continue
		}
		if got != want {
			t.Errorf("Map(%q) = %q, want %q", arn, got, want)
		}
	}
}

func TestPolicy_MapRejects(t *testing.T) {
	p := testPolicy(t)
	bad := map[string]string{
		"other account":         "arn:aws:sts::999999999999:assumed-role/AWSReservedSSO_AdministratorAccess_abc/alice",
		"other role":            "arn:aws:sts::123456789012:assumed-role/workstation-role/alice",
		"role only contains it": "arn:aws:sts::123456789012:assumed-role/xAWSReservedSSO_y/alice",
		"iam user":              "arn:aws:iam::123456789012:user/alice",
		"iam user with path":    "arn:aws:iam::123456789012:user/AWSReservedSSO_x/alice",
		"federated user":        "arn:aws:sts::123456789012:federated-user/alice",
		"account root":          "arn:aws:iam::123456789012:root",
		"extra resource part":   "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/y/alice",
		"missing session":       "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x",
		"region set":            "arn:aws:sts:eu-west-1:123456789012:assumed-role/AWSReservedSSO_x/alice",
		"extra field":           "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice:more",
		"not an arn":            "alice",
		"reserved name":         "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/root",
		"empty":                 "",
	}
	for name, arn := range bad {
		if got, err := p.Map(arn); err == nil {
			t.Errorf("%s: Map(%q) = %q, want error", name, arn, got)
		}
	}
}

func TestPolicy_CustomRolePattern(t *testing.T) {
	p, err := NewPolicy("123456789012", "^team-(dev|ops)$")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Map("arn:aws:sts::123456789012:assumed-role/team-dev/alice"); err != nil {
		t.Errorf("configured role should be accepted: %v", err)
	}
	if _, err := p.Map("arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice"); err == nil {
		t.Error("a role outside the configured pattern must be refused")
	}
}

func TestNewPolicy_RejectsBadConfig(t *testing.T) {
	cases := map[string][2]string{
		"no accounts":     {"", ""},
		"only separators": {" , ", ""},
		"short account":   {"12345", ""},
		"non-digits":      {"12345678901a", ""},
		"bad pattern":     {"123456789012", "("},
	}
	for name, c := range cases {
		if _, err := NewPolicy(c[0], c[1]); err == nil {
			t.Errorf("%s: NewPolicy(%q, %q) should fail", name, c[0], c[1])
		}
	}
}

func TestPolicy_ZeroValueRefusesEveryone(t *testing.T) {
	var p Policy
	if _, err := p.Map("arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice"); err == nil {
		t.Error("a policy with no accounts must refuse")
	}
}
