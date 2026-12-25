package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeHost models the parts of a Linux host the local backend touches: the
// account and group databases (lost on instance replace) and the owners of the
// directories under /home (kept).
type fakeHost struct {
	passwd map[string]int    // name -> uid
	gids   map[string]int    // name -> primary gid
	groups map[string]int    // group name -> gid
	homes  map[string][2]int // name -> uid, gid owning /home/name
	next   int               // what useradd would pick without --uid
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		passwd: map[string]int{}, gids: map[string]int{}, groups: map[string]int{},
		homes: map[string][2]int{}, next: 1001,
	}
}

func (h *fakeHost) userOf(uid int) (string, bool) {
	for n, u := range h.passwd {
		if u == uid {
			return n, true
		}
	}
	return "", false
}

func (h *fakeHost) groupOf(gid int) (string, bool) {
	for n, g := range h.groups {
		if g == gid {
			return n, true
		}
	}
	return "", false
}

func flagValue(args []string, flag string) (string, bool) {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return args[i+1], true
		}
	}
	return "", false
}

func (h *fakeHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	notFound := errors.New("exit status 2")
	switch name {
	case "id":
		uid, ok := h.passwd[args[len(args)-1]]
		if !ok {
			return nil, notFound
		}
		switch args[0] {
		case "-nG":
			return []byte(args[1] + " " + ManagedGroup + "\n"), nil
		case "-g":
			return []byte(strconv.Itoa(h.gids[args[1]]) + "\n"), nil
		}
		return []byte(strconv.Itoa(uid) + "\n"), nil
	case "getent":
		switch {
		case args[0] == "passwd" && len(args) == 1:
			var b strings.Builder
			for n, u := range h.passwd {
				fmt.Fprintf(&b, "%s:x:%d:%d::/home/%s:/bin/bash\n", n, u, h.gids[n], n)
			}
			return []byte(b.String()), nil
		case args[0] == "group" && len(args) == 1:
			var b strings.Builder
			for n, g := range h.groups {
				fmt.Fprintf(&b, "%s:x:%d:\n", n, g)
			}
			return []byte(b.String()), nil
		case args[0] == "passwd":
			if n, err := strconv.Atoi(args[1]); err == nil {
				if _, ok := h.userOf(n); ok {
					return []byte("x"), nil
				}
			}
			return nil, notFound
		case args[0] == "group":
			if n, err := strconv.Atoi(args[1]); err == nil {
				if _, ok := h.groupOf(n); ok {
					return []byte("x"), nil
				}
				return nil, notFound
			}
			if _, ok := h.groups[args[1]]; ok {
				return []byte("x"), nil
			}
			return nil, notFound
		}
	case "stat":
		o, ok := h.homes[filepath.Base(args[len(args)-1])]
		if !ok {
			return nil, notFound
		}
		return fmt.Appendf(nil, "%d:%d\n", o[0], o[1]), nil
	case "find":
		var b strings.Builder
		for _, o := range h.homes {
			fmt.Fprintf(&b, "%d:%d\n", o[0], o[1])
		}
		return []byte(b.String()), nil
	case "groupadd":
		gname := args[len(args)-1]
		gid := 900 + len(h.groups)
		if v, ok := flagValue(args, "--gid"); ok {
			gid, _ = strconv.Atoi(v)
		}
		if _, taken := h.groupOf(gid); taken {
			return []byte("gid in use"), errors.New("exit status 4")
		}
		h.groups[gname] = gid
		return nil, nil
	case "useradd":
		uname := args[len(args)-1]
		uid := h.next
		if v, ok := flagValue(args, "--uid"); ok {
			uid, _ = strconv.Atoi(v)
		}
		if _, taken := h.userOf(uid); taken {
			return []byte("uid in use"), errors.New("exit status 4")
		}
		gid := uid
		if v, ok := flagValue(args, "--gid"); ok {
			gid, _ = strconv.Atoi(v)
		} else {
			h.groups[uname] = gid
		}
		h.passwd[uname], h.gids[uname] = uid, gid
		if uid >= h.next {
			h.next = uid + 1
		}
		// useradd does not change the owner of a home that already exists.
		if _, ok := h.homes[uname]; !ok {
			h.homes[uname] = [2]int{uid, gid}
		}
		return nil, nil
	}
	return nil, nil
}

// replace models an instance replace: the account databases are rebuilt, /home stays.
func (h *fakeHost) replace() {
	h.passwd, h.gids, h.groups, h.next = map[string]int{}, map[string]int{}, map[string]int{}, 1001
}

// ownsOthersHome reports the first home that an account other than its user owns.
func (h *fakeHost) ownsOthersHome() string {
	names := make([]string, 0, len(h.homes))
	for n := range h.homes {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if owner, ok := h.userOf(h.homes[n][0]); ok && owner != n {
			return fmt.Sprintf("/home/%s is owned by the uid of %s", n, owner)
		}
	}
	return ""
}

func ensureAll(t *testing.T, p *LocalProvisioner, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := p.EnsureUser(context.Background(), n); err != nil {
			t.Fatalf("EnsureUser(%s): %v", n, err)
		}
	}
}

// After an instance replace the accounts come back in whatever order people
// connect, and somebody new may connect first. Every account must still get the
// ids that own its home, and nobody may get ids that own someone else's.
func TestLocalProvisioner_IDsSurviveReplaceInAnyOrder(t *testing.T) {
	orders := [][]string{
		{"carol", "alice", "bob"}, // a new user first
		{"bob", "carol", "alice"},
		{"alice", "bob", "carol"},
		{"carol", "dave", "bob", "alice"}, // two new users first
	}
	for _, order := range orders {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			h := newFakeHost()
			p := &LocalProvisioner{Run: h.run, Log: testLogger(), IDs: &IDMap{Path: filepath.Join(t.TempDir(), "state", "ids")}}
			ensureAll(t, p, "alice", "bob")
			alice, bob := h.passwd["alice"], h.passwd["bob"]

			h.replace()
			ensureAll(t, p, order...)

			if h.passwd["alice"] != alice || h.passwd["bob"] != bob {
				t.Errorf("ids changed: alice %d -> %d, bob %d -> %d", alice, h.passwd["alice"], bob, h.passwd["bob"])
			}
			if msg := h.ownsOthersHome(); msg != "" {
				t.Error(msg)
			}
		})
	}
}

// The same guarantee must hold on a host whose homes were created before the id
// file existed: the owners of the directories under /home are reserved too.
func TestLocalProvisioner_NewAccountAvoidsOwnersOfExistingHomes(t *testing.T) {
	h := newFakeHost()
	h.homes["alice"] = [2]int{1001, 1001}
	h.homes["bob"] = [2]int{1002, 1002}
	p := &LocalProvisioner{Run: h.run, Log: testLogger(), IDs: &IDMap{Path: filepath.Join(t.TempDir(), "ids")}}

	ensureAll(t, p, "carol", "alice", "bob")

	if h.passwd["alice"] != 1001 || h.passwd["bob"] != 1002 {
		t.Errorf("alice %d, bob %d; want 1001, 1002", h.passwd["alice"], h.passwd["bob"])
	}
	if h.passwd["carol"] <= 1002 {
		t.Errorf("carol got uid %d, which is not above the owners of existing homes", h.passwd["carol"])
	}
	if msg := h.ownsOthersHome(); msg != "" {
		t.Error(msg)
	}
}

// When the ids that own a home are held by another account, creating a second
// owner would give one of them the other's files. The login is refused instead.
func TestLocalProvisioner_RefusesWhenHomeOwnerIsAnotherAccount(t *testing.T) {
	h := newFakeHost()
	h.homes["alice"] = [2]int{1001, 1001}
	h.passwd["mallory"], h.gids["mallory"], h.groups["mallory"] = 1001, 1001, 1001
	p := &LocalProvisioner{Run: h.run, Log: testLogger(), IDs: &IDMap{Path: filepath.Join(t.TempDir(), "ids")}}

	if err := p.EnsureUser(context.Background(), "alice"); err == nil {
		t.Fatal("expected refusal")
	}
	if _, created := h.passwd["alice"]; created {
		t.Error("no account may be created")
	}
}

// A home whose group is a system group is not a reason to make that group the
// account's primary group.
func TestLocalProvisioner_DoesNotAdoptSystemGroup(t *testing.T) {
	h := newFakeHost()
	h.homes["alice"] = [2]int{1001, 10}
	h.groups["wheel"] = 10
	p := &LocalProvisioner{Run: h.run, Log: testLogger(), IDs: &IDMap{Path: filepath.Join(t.TempDir(), "ids")}}

	ensureAll(t, p, "alice")
	if h.passwd["alice"] != 1001 {
		t.Errorf("uid = %d, want the home owner 1001", h.passwd["alice"])
	}
	if h.gids["alice"] < minUserUID {
		t.Errorf("primary gid = %d, must be a regular group", h.gids["alice"])
	}
}

func TestIDMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "ids")
	m := &IDMap{Path: path}

	if got, err := m.Load(); err != nil || len(got) != 0 {
		t.Fatalf("missing file: got %v, %v; want empty", got, err)
	}
	if err := m.Put("alice", 1001, 1001); err != nil {
		t.Fatal(err)
	}
	if err := m.Put("bob", 1002, 1005); err != nil {
		t.Fatal(err)
	}
	got, err := (&IDMap{Path: path}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if got["alice"] != (IDs{1001, 1001}) || got["bob"] != (IDs{1002, 1005}) || len(got) != 2 {
		t.Errorf("got %v", got)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v, %v; want 0700", fi.Mode().Perm(), err)
	}

	t.Run("an entry is never changed", func(t *testing.T) {
		if err := m.Put("alice", 1009, 1009); err == nil {
			t.Error("expected an error for different ids")
		}
		if err := m.Put("alice", 1001, 1001); err != nil {
			t.Errorf("recording the same ids again must succeed: %v", err)
		}
	})

	t.Run("ids are never shared", func(t *testing.T) {
		if err := m.Put("carol", 1001, 1007); err == nil {
			t.Error("expected an error for a uid another name holds")
		}
	})

	t.Run("bad content is an error, not an empty map", func(t *testing.T) {
		for _, body := range []string{"alice:1001\n", "alice:x:1001\n", "alice:500:1001\n", "Alice:1001:1001\n", "alice:1001:1001\nalice:1002:1002\n", "alice:1001:1001\nbob:1001:1002\n"} {
			bad := filepath.Join(t.TempDir(), "ids")
			if err := os.WriteFile(bad, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := (&IDMap{Path: bad}).Load(); err == nil {
				t.Errorf("%q: got %v, want error", body, got)
			}
		}
	})

	t.Run("a file others can write is refused", func(t *testing.T) {
		loose := filepath.Join(t.TempDir(), "ids")
		if err := os.WriteFile(loose, []byte("alice:1001:1001\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, 0o666); err != nil {
			t.Fatal(err)
		}
		if got, err := (&IDMap{Path: loose}).Load(); err == nil {
			t.Errorf("got %v, want error", got)
		}
	})

	t.Run("nil map records nothing and holds nothing", func(t *testing.T) {
		var none *IDMap
		if got, err := none.Load(); err != nil || len(got) != 0 {
			t.Errorf("got %v, %v", got, err)
		}
		if err := none.Put("alice", 1001, 1001); err != nil {
			t.Error(err)
		}
	})
}
