package session

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

type call struct {
	name string
	args []string
}

// fakeRunner records every command and returns canned results decided by respond.
type fakeRunner struct {
	calls   []call
	respond func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{name, args})
	if f.respond != nil {
		out, err := f.respond(name, args)
		// Default `id` success to an account this agent created when a test didn't
		// specify one, so the provisioner's checks pass for "user exists" cases.
		if name == "id" && err == nil && len(out) == 0 {
			return defaultID(args), nil
		}
		return out, err
	}
	if name == "id" {
		return defaultID(args), nil
	}
	return nil, nil
}

// defaultID answers `id -u` with a regular uid and `id -nG` with the user's own
// group plus the agent's group.
func defaultID(args []string) []byte {
	if len(args) > 0 && args[0] == "-nG" {
		return []byte("alice " + ManagedGroup + "\n")
	}
	return []byte("1001\n")
}

func (f *fakeRunner) called(name string, firstArg string) bool {
	for _, c := range f.calls {
		if c.name == name && len(c.args) > 0 && c.args[0] == firstArg {
			return true
		}
	}
	return false
}

func TestLocalProvisioner_CreatesWhenAbsentSkipsWhenPresent(t *testing.T) {
	t.Run("absent -> useradd", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" {
				return nil, errors.New("no such user")
			}
			return nil, nil
		}}
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		if !f.called("useradd", "--create-home") {
			t.Errorf("expected useradd --create-home, calls: %+v", f.calls)
		}
	})

	t.Run("present -> no useradd", func(t *testing.T) {
		f := &fakeRunner{} // id returns success (nil) by default
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		for _, c := range f.calls {
			if c.name == "useradd" {
				t.Errorf("useradd must not be called when the user exists")
			}
		}
	})
}

func TestLocalProvisioner_ExistingAccounts(t *testing.T) {
	// respondFor builds a runner where the account exists with the given uid and groups.
	respondFor := func(uid, groups string) *fakeRunner {
		return &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" && len(args) > 0 && args[0] == "-nG" {
				return []byte(groups + "\n"), nil
			}
			if name == "id" {
				return []byte(uid + "\n"), nil
			}
			return nil, nil
		}}
	}
	noUseradd := func(t *testing.T, f *fakeRunner) {
		t.Helper()
		if f.argsOf("useradd") != nil || f.argsOf("usermod") != nil {
			t.Errorf("an existing account must not be changed, calls: %+v", f.calls)
		}
	}

	t.Run("created by the agent -> used", func(t *testing.T) {
		f := respondFor("1001", "alice "+ManagedGroup)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		noUseradd(t, f)
	})

	t.Run("not created by the agent -> refused", func(t *testing.T) {
		f := respondFor("1001", "rocky adm wheel systemd-journal")
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "rocky"); err == nil {
			t.Fatal("expected refusal for an account outside the agent's group")
		}
		noUseradd(t, f)
	})

	t.Run("group name is matched whole", func(t *testing.T) {
		f := respondFor("1001", "bob x"+ManagedGroup+" "+ManagedGroup+"x")
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "bob"); err == nil {
			t.Fatal("expected refusal: no group is exactly the agent's group")
		}
	})

	t.Run("group lookup fails -> refused", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" && len(args) > 0 && args[0] == "-nG" {
				return nil, errors.New("id failed")
			}
			return nil, nil
		}}
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err == nil {
			t.Fatal("expected refusal when membership cannot be read")
		}
	})

	t.Run("system uid -> refused even in the group", func(t *testing.T) {
		f := respondFor("998", "svc "+ManagedGroup)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "svc"); err == nil {
			t.Fatal("expected refusal for a uid below the regular range")
		}
	})
}

// CheckUser is the read-only form used while a connection is authenticated: it
// accepts what EnsureUser would use as is, and never creates or changes anything.
func TestProvisioner_CheckUser(t *testing.T) {
	readOnly := func(t *testing.T, f *fakeRunner) {
		t.Helper()
		for _, c := range f.calls {
			if c.name != "id" && c.name != "getent" {
				t.Errorf("CheckUser ran %s %v", c.name, c.args)
			}
		}
	}
	local := func(respond func(string, []string) ([]byte, error)) (*LocalProvisioner, *fakeRunner) {
		f := &fakeRunner{respond: respond}
		return &LocalProvisioner{Run: f.run, Log: testLogger()}, f
	}

	t.Run("local: account of this agent -> ok", func(t *testing.T) {
		p, f := local(nil)
		if err := p.CheckUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		readOnly(t, f)
	})
	t.Run("local: account outside the group -> refused", func(t *testing.T) {
		p, f := local(func(name string, args []string) ([]byte, error) {
			if name == "id" && args[0] == "-nG" {
				return []byte("rocky wheel\n"), nil
			}
			return nil, nil
		})
		if err := p.CheckUser(context.Background(), "rocky"); err == nil {
			t.Fatal("expected refusal")
		}
		readOnly(t, f)
	})
	t.Run("local: no such account -> refused, not created", func(t *testing.T) {
		p, f := local(func(name string, _ []string) ([]byte, error) {
			if name == "id" {
				return nil, errors.New("no such user")
			}
			return nil, nil
		})
		if err := p.CheckUser(context.Background(), "ghost"); err == nil {
			t.Fatal("expected refusal")
		}
		readOnly(t, f)
	})
	t.Run("sssd: resolvable -> ok, unresolvable -> refused", func(t *testing.T) {
		ok := &fakeRunner{}
		if err := (&SSSDProvisioner{Run: ok.run, Log: testLogger()}).CheckUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		bad := &fakeRunner{respond: func(string, []string) ([]byte, error) { return nil, errors.New("not found") }}
		if err := (&SSSDProvisioner{Run: bad.run, Log: testLogger()}).CheckUser(context.Background(), "ghost"); err == nil {
			t.Fatal("expected refusal")
		}
	})
}

// Two first requests can both find the group missing; the one whose groupadd
// loses must still succeed.
func TestLocalProvisioner_ManagedGroupCreatedConcurrently(t *testing.T) {
	lookups := 0
	f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "id", name == "stat":
			return nil, errors.New("absent")
		case name == "getent" && len(args) == 2 && args[1] == ManagedGroup:
			if lookups++; lookups == 1 {
				return nil, errors.New("not found")
			}
			return []byte(ManagedGroup + ":x:990:"), nil
		case name == "groupadd" && slices.Contains(args, ManagedGroup):
			return []byte("group exists"), errors.New("exit status 9")
		}
		return nil, nil
	}}
	p := &LocalProvisioner{Run: f.run, Log: testLogger()}
	if err := p.EnsureUser(context.Background(), "alice"); err != nil {
		t.Fatalf("the group exists after all, so the account must be created: %v", err)
	}
	if f.argsOf("useradd") == nil {
		t.Error("expected useradd")
	}
}

func TestLocalProvisioner_NewAccountJoinsManagedGroup(t *testing.T) {
	respondFor := func(groupExists bool) *fakeRunner {
		return &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			switch {
			case name == "id", name == "stat":
				return nil, errors.New("absent")
			case name == "getent" && len(args) == 2 && args[0] == "group" && args[1] == ManagedGroup:
				if groupExists {
					return []byte(ManagedGroup + ":x:990:"), nil
				}
				return nil, errors.New("not found")
			}
			return nil, nil
		}}
	}

	t.Run("group missing -> created first", func(t *testing.T) {
		f := respondFor(false)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		want := []string{"--system", "--", ManagedGroup}
		if g := f.argsOf("groupadd"); !slices.Equal(g, want) {
			t.Errorf("groupadd args = %v, want %v", g, want)
		}
		if !hasFlag(f.argsOf("useradd"), "--groups", ManagedGroup) {
			t.Errorf("expected useradd --groups %s, got %v", ManagedGroup, f.argsOf("useradd"))
		}
	})

	t.Run("group present -> not recreated", func(t *testing.T) {
		f := respondFor(true)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
		if f.argsOf("groupadd") != nil {
			t.Errorf("must not recreate the group, calls: %+v", f.calls)
		}
		if !hasFlag(f.argsOf("useradd"), "--groups", ManagedGroup) {
			t.Errorf("expected useradd --groups %s, got %v", ManagedGroup, f.argsOf("useradd"))
		}
	})

	t.Run("group cannot be created -> no account", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" || name == "stat" || name == "getent" || name == "groupadd" {
				return nil, errors.New("failed")
			}
			return nil, nil
		}}
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "alice"); err == nil {
			t.Fatal("expected an error when the group cannot be created")
		}
		if f.argsOf("useradd") != nil {
			t.Error("must not create an account it could not mark as its own")
		}
	})
}

// argsOf returns the args of the first call to name, or nil.
func (f *fakeRunner) argsOf(name string) []string {
	for _, c := range f.calls {
		if c.name == name {
			return c.args
		}
	}
	return nil
}

// hasFlag reports whether args contains flag immediately followed by value.
func hasFlag(args []string, flag, value string) bool {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

// A home left on the persistent /home volume by a previous instance must be
// reclaimed by uid, otherwise the recreated account cannot write its own files
// and a later user silently inherits them. Regression guard for the connect-order
// UID shift observed on the multi-user workstation.
func TestLocalProvisioner_AdoptsUIDFromPersistedHome(t *testing.T) {
	// respondFor builds a runner where the user is absent, `stat` reports the
	// given owner for the leftover home, and getent behaves per the flags.
	respondFor := func(statOut string, uidTaken, groupExists bool) *fakeRunner {
		return &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			switch name {
			case "id":
				return nil, errors.New("no such user")
			case "stat":
				if statOut == "" {
					return nil, errors.New("no such file")
				}
				return []byte(statOut + "\n"), nil
			case "getent":
				if len(args) == 1 { // whole database: one regular account and its group
					return []byte("bob:x:1002:1002::/home/bob:/bin/bash\n"), nil
				}
				if len(args) > 0 && args[0] == "passwd" {
					if uidTaken {
						return []byte("bob:x:1002:..."), nil
					}
					return nil, errors.New("not found")
				}
				if len(args) > 0 && args[0] == "group" {
					if groupExists {
						return []byte("qj6559-a:x:1002:"), nil
					}
					return nil, errors.New("not found")
				}
			}
			return nil, nil
		}}
	}

	t.Run("free uid -> adopted, group recreated", func(t *testing.T) {
		f := respondFor("1002:1002", false, false)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "qj6559-a"); err != nil {
			t.Fatal(err)
		}
		args := f.argsOf("useradd")
		if !hasFlag(args, "--uid", "1002") || !hasFlag(args, "--gid", "1002") {
			t.Errorf("expected adopted --uid/--gid 1002, got useradd %v", args)
		}
		// The group must be recreated first, or `useradd --gid` fails.
		if !slices.ContainsFunc(f.calls, func(c call) bool {
			return c.name == "groupadd" && hasFlag(c.args, "--gid", "1002")
		}) {
			t.Errorf("expected groupadd --gid 1002, calls: %+v", f.calls)
		}
		// `--` must still terminate options so a username is never read as a flag.
		if len(args) < 2 || args[len(args)-2] != "--" {
			t.Errorf("expected `-- username` to terminate args, got %v", args)
		}
	})

	t.Run("existing group -> adopted without groupadd", func(t *testing.T) {
		f := respondFor("1002:1002", false, true)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "qj6559-a"); err != nil {
			t.Fatal(err)
		}
		if !hasFlag(f.argsOf("useradd"), "--uid", "1002") {
			t.Errorf("expected adopted uid, got %v", f.argsOf("useradd"))
		}
		if f.argsOf("groupadd") != nil {
			t.Error("must not recreate a group that already exists")
		}
	})

	t.Run("uid already taken -> refused, no second owner", func(t *testing.T) {
		f := respondFor("1002:1002", true, true)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "qj6559-a"); err == nil {
			t.Fatal("expected refusal: another account holds the uid that owns this home")
		}
		if f.argsOf("useradd") != nil {
			t.Error("must not create an account when its home belongs to another account's uid")
		}
	})

	// freshUID returns the --uid passed to useradd, which must be a new regular id.
	freshUID := func(t *testing.T, f *fakeRunner) {
		t.Helper()
		v, ok := flagValue(f.argsOf("useradd"), "--uid")
		g, _ := flagValue(f.argsOf("useradd"), "--gid")
		if !ok || v != "1003" || g != "1003" {
			t.Errorf("expected fresh ids 1003:1003 (one above the highest in use), got useradd %v", f.argsOf("useradd"))
		}
	}

	t.Run("system uid -> never adopted", func(t *testing.T) {
		f := respondFor("0:0", false, false)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "qj6559-a"); err != nil {
			t.Fatal(err)
		}
		freshUID(t, f)
	})

	t.Run("no persisted home -> fresh ids", func(t *testing.T) {
		f := respondFor("", false, false)
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "newbie"); err != nil {
			t.Fatal(err)
		}
		freshUID(t, f)
	})

	t.Run("account list unreadable -> no account", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" || name == "stat" || (name == "getent" && len(args) == 1) {
				return nil, errors.New("failed")
			}
			return nil, nil
		}}
		p := &LocalProvisioner{Run: f.run, Log: testLogger()}
		if err := p.EnsureUser(context.Background(), "newbie"); err == nil {
			t.Fatal("expected an error: ids cannot be chosen without the account list")
		}
		if f.argsOf("useradd") != nil {
			t.Error("must not create an account with guessed ids")
		}
	})
}

func TestSSSDProvisioner_RequiresResolvableUser(t *testing.T) {
	f := &fakeRunner{respond: func(name string, _ []string) ([]byte, error) {
		if name == "getent" {
			return nil, errors.New("not found")
		}
		return nil, nil
	}}
	p := &SSSDProvisioner{Run: f.run, Log: testLogger()}
	if err := p.EnsureUser(context.Background(), "ghost"); err == nil {
		t.Fatal("expected error when the directory does not resolve the user")
	}
	// must never try to create a user
	if f.called("useradd", "--create-home") {
		t.Error("sssd backend must never create users")
	}
}

func TestManager_EnsureSession(t *testing.T) {
	newMgr := func(f *fakeRunner) *Manager {
		return NewManager(&LocalProvisioner{Run: f.run, Log: testLogger()}, f.run, testLogger())
	}

	t.Run("creates a virtual session when none exists", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "dcv" && args[0] == "describe-session" {
				return nil, errors.New("no session") // not running yet
			}
			return nil, nil
		}}
		sid, err := newMgr(f).EnsureSession(context.Background(), "alice")
		if err != nil {
			t.Fatal(err)
		}
		if sid != "alice" {
			t.Errorf("sid = %q, want alice", sid)
		}
		// verify the create-session args are exactly the validated form
		var create []string
		for _, c := range f.calls {
			if c.name == "dcv" && c.args[0] == "create-session" {
				create = c.args
			}
		}
		want := []string{"create-session", "--type", "virtual", "--owner", "alice", "--user", "alice", "alice"}
		if !slices.Equal(create, want) {
			t.Errorf("create-session args = %v, want %v", create, want)
		}
	})

	t.Run("idempotent when the session already exists", func(t *testing.T) {
		f := &fakeRunner{} // describe-session returns success -> exists
		if _, err := newMgr(f).EnsureSession(context.Background(), "bob"); err != nil {
			t.Fatal(err)
		}
		if f.called("dcv", "create-session") {
			t.Error("must not create a session that already exists")
		}
	})
}

func TestApplyUserLimits(t *testing.T) {
	t.Run("no limits -> no systemctl call", func(t *testing.T) {
		f := &fakeRunner{}
		if err := ApplyUserLimits(context.Background(), f.run, "alice", Limits{}); err != nil {
			t.Fatal(err)
		}
		if f.called("systemctl", "set-property") {
			t.Error("empty limits must not call systemctl")
		}
	})

	t.Run("applies configured caps to the user's slice", func(t *testing.T) {
		f := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
			if name == "id" {
				return []byte("1002\n"), nil
			}
			return nil, nil
		}}
		err := ApplyUserLimits(context.Background(), f.run, "alice",
			Limits{CPUQuota: "200%", MemoryMax: "4G", TasksMax: "4096"})
		if err != nil {
			t.Fatal(err)
		}
		var sc *call
		for i := range f.calls {
			if f.calls[i].name == "systemctl" {
				sc = &f.calls[i]
			}
		}
		if sc == nil {
			t.Fatal("expected a systemctl set-property call")
		}
		joined := strings.Join(sc.args, " ")
		for _, want := range []string{"set-property", "user-1002.slice", "CPUQuota=200%", "MemoryMax=4G", "TasksMax=4096"} {
			if !strings.Contains(joined, want) {
				t.Errorf("set-property args missing %q: %v", want, sc.args)
			}
		}
	})
}

func TestDetectProvisioner(t *testing.T) {
	sssd := &fakeRunner{} // systemctl is-active succeeds -> sssd
	if got := DetectProvisioner(context.Background(), sssd.run, testLogger()).Name(); got != "sssd" {
		t.Errorf("with sssd active, got %q, want sssd", got)
	}
	local := &fakeRunner{respond: func(name string, _ []string) ([]byte, error) {
		return nil, errors.New("inactive")
	}}
	if got := DetectProvisioner(context.Background(), local.run, testLogger()).Name(); got != "local" {
		t.Errorf("without sssd, got %q, want local", got)
	}
}

func TestEnsureHandler(t *testing.T) {
	f := &fakeRunner{} // user exists, session exists -> trivial happy path
	mgr := NewManager(&LocalProvisioner{Run: f.run, Log: testLogger()}, f.run, testLogger())

	authn := func(_ context.Context, token string) (string, error) {
		if token == "good" {
			return "alice", nil
		}
		return "", errors.New("bad token")
	}
	h := NewHandler(authn, mgr, testLogger())

	post := func(v url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/ensure-session", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	t.Run("valid token -> 200 with sessionId", func(t *testing.T) {
		rr := post(url.Values{"authenticationToken": {"good"}})
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		if !strings.Contains(rr.Body.String(), `"sessionId":"alice"`) {
			t.Errorf("body = %q", rr.Body.String())
		}
	})

	t.Run("bad token -> 401", func(t *testing.T) {
		if rr := post(url.Values{"authenticationToken": {"nope"}}); rr.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("GET -> 405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ensure-session", nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d, want 405", rr.Code)
		}
	})

	t.Run("authenticated but authz denies -> 403 (no provisioning)", func(t *testing.T) {
		hd := NewHandler(authn, mgr, testLogger())
		hd.Authz = denyAuthz{}
		req := httptest.NewRequest(http.MethodPost, "/ensure-session", strings.NewReader(url.Values{"authenticationToken": {"good"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		hd.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("status = %d, want 403 when authz denies", rec.Code)
		}
	})
}

// denyAuthz implements authz.Authorizer and refuses everyone.
type denyAuthz struct{}

func (denyAuthz) Allowed(context.Context, string) (bool, error) { return false, nil }
