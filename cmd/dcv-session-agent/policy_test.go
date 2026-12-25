package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestCallerPolicy(t *testing.T) {
	fromMetadata := func(id string, err error) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return id, err }
	}
	unused := func(context.Context) (string, error) {
		t.Error("instance metadata must not be read when accounts are configured")
		return "", errors.New("unused")
	}

	t.Run("configured accounts are used as given", func(t *testing.T) {
		t.Setenv("DSA_ALLOWED_ACCOUNTS", "210987654321,123456789012")
		t.Setenv("DSA_ALLOWED_ROLE_PATTERN", "")
		p, err := callerPolicy(context.Background(), unused)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Accounts(); !slices.Equal(got, []string{"123456789012", "210987654321"}) {
			t.Errorf("accounts = %v", got)
		}
		if p.RolePattern() != "^AWSReservedSSO_" {
			t.Errorf("role pattern = %q", p.RolePattern())
		}
	})

	t.Run("unset -> the instance's account", func(t *testing.T) {
		t.Setenv("DSA_ALLOWED_ACCOUNTS", "")
		p, err := callerPolicy(context.Background(), fromMetadata("123456789012", nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Accounts(); !slices.Equal(got, []string{"123456789012"}) {
			t.Errorf("accounts = %v", got)
		}
	})

	refused := map[string]struct {
		accounts, pattern string
		metadata          func(context.Context) (string, error)
	}{
		"unset and metadata fails":       {"", "", fromMetadata("", errors.New("no route"))},
		"unset and metadata gives junk":  {"", "", fromMetadata("not-an-account", nil)},
		"configured account is not one":  {"12345", "", unused},
		"configured list is only commas": {",,", "", unused},
		"role pattern does not compile":  {"123456789012", "(", unused},
	}
	for name, c := range refused {
		t.Run(name+" -> no policy", func(t *testing.T) {
			t.Setenv("DSA_ALLOWED_ACCOUNTS", c.accounts)
			t.Setenv("DSA_ALLOWED_ROLE_PATTERN", c.pattern)
			if p, err := callerPolicy(context.Background(), c.metadata); err == nil {
				t.Errorf("got policy for accounts %v, want error", p.Accounts())
			}
		})
	}
}
