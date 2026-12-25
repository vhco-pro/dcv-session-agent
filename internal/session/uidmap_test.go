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

	failUseradd bool     // the next useradd fails after its checks
	ran         []string // commands that change the host, in order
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
	if name == "useradd" || name == "groupadd" || name == "groupdel" {
		h.ran = append(h.ran, name+" "+strings.Join(args, " "))
	}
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
	case "find":
		var b strings.Builder
		for n, o := range h.homes {
			fmt.Fprintf(&b, "%d:%d:%s\n", o[0], o[1], n)
		}
		return []byte(b.String()), nil
	case "groupadd":
		gname := args[len(args)-1]
		if _, exists := h.groups[gname]; exists {
			return []byte("group exists"), errors.New("exit status 9")
		}
		gid := 900 + len(h.groups)
		if v, ok := flagValue(args, "--gid"); ok {
			gid, _ = strconv.Atoi(v)
		}
		if _, taken := h.groupOf(gid); taken {
			return []byte("gid in use"), errors.New("exit status 4")
		}
		h.groups[gname] = gid
		return nil, nil
	case "groupdel":
		delete(h.groups, args[len(args)-1])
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
			if _, exists := h.groupOf(gid); !exists {
				return []byte("group does not exist"), errors.New("exit status 6")
			}
		} else {
			if _, exists := h.groups[uname]; exists {
				return []byte("group exists"), errors.New("exit status 9")
			}
			h.groups[uname] = gid
		}
		if h.failUseradd {
			h.failUseradd = false
			return []byte("cannot lock /etc/passwd"), errors.New("exit status 1")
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

// created reports whether a command that changes the host ran with this prefix.
func (h *fakeHost) created(prefix string) bool {
	return slices.ContainsFunc(h.ran, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// sharedIDs reports the first uid or primary gid that two accounts hold.
func (h *fakeHost) sharedIDs() string {
	uids, gids := map[int]string{}, map[int]string{}
	names := make([]string, 0, len(h.passwd))
	for n := range h.passwd {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if o, dup := uids[h.passwd[n]]; dup {
			return fmt.Sprintf("%s and %s share uid %d", o, n, h.passwd[n])
		}
		if o, dup := gids[h.gids[n]]; dup {
			return fmt.Sprintf("%s and %s share primary gid %d", o, n, h.gids[n])
		}
		uids[h.passwd[n]], gids[h.gids[n]] = n, n
	}
	return ""
}

func localOn(h *fakeHost, path string) *LocalProvisioner {
	return &LocalProvisioner{Run: h.run, Log: testLogger(), IDs: &IDMap{Path: path}}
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
			path := filepath.Join(t.TempDir(), "state", "ids")
			ensureAll(t, localOn(h, path), "alice", "bob")
			alice, bob := h.passwd["alice"], h.passwd["bob"]

			// The new instance starts a new agent; only the file carries over.
			h.replace()
			ensureAll(t, localOn(h, path), order...)

			if h.passwd["alice"] != alice || h.passwd["bob"] != bob {
				t.Errorf("ids changed: alice %d -> %d, bob %d -> %d", alice, h.passwd["alice"], bob, h.passwd["bob"])
			}
			if msg := h.ownsOthersHome(); msg != "" {
				t.Error(msg)
			}
			if msg := h.sharedIDs(); msg != "" {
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

// refused asserts that the account is not created and that the refusal came
// before anything on the host was changed for it.
func refused(t *testing.T, h *fakeHost, p *LocalProvisioner, name string) {
	t.Helper()
	before := len(h.ran)
	if err := p.EnsureUser(context.Background(), name); err == nil {
		t.Fatalf("EnsureUser(%s): expected refusal", name)
	}
	if _, exists := h.passwd[name]; exists {
		t.Errorf("%s must not be created", name)
	}
	for _, c := range h.ran[before:] {
		if !strings.Contains(c, ManagedGroup) {
			t.Errorf("refusal must come before the host is changed, ran %q", c)
		}
	}
}

// When the uid that owns a home is held by another account, creating a second
// holder would give one of them the other's files. The login is refused instead.
func TestLocalProvisioner_RefusesWhenHomeOwnerIsAnotherAccount(t *testing.T) {
	h := newFakeHost()
	h.homes["alice"] = [2]int{1001, 1001}
	h.passwd["mallory"], h.gids["mallory"], h.groups["mallory"] = 1001, 1001, 1001
	refused(t, h, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
}

// The image's own account often has uid 1000. A returning user whose home is
// owned by that uid must not become a second holder of it.
func TestLocalProvisioner_RefusesHomeOwnedByImageAccount(t *testing.T) {
	h := newFakeHost()
	h.passwd["ec2-user"], h.gids["ec2-user"], h.groups["ec2-user"] = 1000, 1000, 1000
	h.homes["ec2-user"] = [2]int{1000, 1000}
	h.homes["alice"] = [2]int{1000, 1000}
	refused(t, h, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
}

// A host that already went through a connect-order shift has two homes owned by
// one uid and no record. Neither user may be created with that uid, in either
// order, and nothing about it may be written to the record.
func TestLocalProvisioner_RefusesUIDThatOwnsTwoHomes(t *testing.T) {
	for _, order := range [][]string{{"alice", "carol"}, {"carol", "alice"}} {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			h := newFakeHost()
			h.homes["alice"] = [2]int{1001, 1001}
			h.homes["carol"] = [2]int{1001, 1001}
			h.homes["bob"] = [2]int{1002, 1002}
			path := filepath.Join(t.TempDir(), "ids")
			p := localOn(h, path)

			for _, n := range order {
				refused(t, h, p, n)
			}
			ensureAll(t, p, "bob") // an unaffected user still gets in
			if h.passwd["bob"] != 1002 {
				t.Errorf("bob uid = %d, want 1002", h.passwd["bob"])
			}
			rec, err := (&IDMap{Path: path}).Load()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := rec["alice"]; ok {
				t.Errorf("the shared uid must not be recorded: %v", rec)
			}
			if _, ok := rec["carol"]; ok {
				t.Errorf("the shared uid must not be recorded: %v", rec)
			}
		})
	}
}

// The same holds when the record names one of them: the recorded uid still owns
// somebody else's home, so its account is not created until that is repaired.
func TestLocalProvisioner_RefusesRecordedUIDThatOwnsAnotherHome(t *testing.T) {
	h := newFakeHost()
	h.homes["alice"] = [2]int{1001, 1001}
	h.homes["carol"] = [2]int{1001, 1005}
	path := filepath.Join(t.TempDir(), "ids")
	if err := (&IDMap{Path: path}).Put("alice", 1001, 1001); err != nil {
		t.Fatal(err)
	}
	p := localOn(h, path)
	refused(t, h, p, "alice")
	refused(t, h, p, "carol")

	// Once an administrator gives carol's home to fresh ids, both get in.
	h.homes["carol"] = [2]int{1005, 1005}
	ensureAll(t, p, "alice", "carol")
	if h.passwd["alice"] != 1001 || h.passwd["carol"] != 1005 {
		t.Errorf("alice %d, carol %d; want 1001, 1005", h.passwd["alice"], h.passwd["carol"])
	}
}

// The primary group is the user's own. A home's group is taken over only when
// nobody else has it; otherwise the user keeps the uid and gets a group of
// their own.
func TestLocalProvisioner_PrimaryGroupIsTheUsersOwn(t *testing.T) {
	cases := map[string]func(h *fakeHost, m *IDMap){
		"system group": func(h *fakeHost, _ *IDMap) {
			h.homes["alice"] = [2]int{1001, 10}
			h.groups["wheel"] = 10
		},
		"another account's private group": func(h *fakeHost, _ *IDMap) {
			h.homes["alice"] = [2]int{1001, 1002}
			h.passwd["bob"], h.gids["bob"], h.groups["bob"] = 1002, 1002, 1002
			h.homes["bob"] = [2]int{1002, 1002}
		},
		"group of an absent user's home": func(h *fakeHost, _ *IDMap) {
			h.homes["alice"] = [2]int{1001, 1002}
			h.homes["bob"] = [2]int{1002, 1002}
		},
		"gid recorded for another name": func(h *fakeHost, m *IDMap) {
			h.homes["alice"] = [2]int{1001, 1002}
			_ = m.Put("bob", 1002, 1002)
		},
		"a shared group that exists under another name": func(h *fakeHost, _ *IDMap) {
			h.homes["alice"] = [2]int{1001, 1500}
			h.groups["staff"] = 1500
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newFakeHost()
			path := filepath.Join(t.TempDir(), "ids")
			foreign := 0
			setup(h, &IDMap{Path: path})
			foreign = h.homes["alice"][1]

			ensureAll(t, localOn(h, path), "alice")
			if h.passwd["alice"] != 1001 {
				t.Errorf("uid = %d, want the home owner 1001", h.passwd["alice"])
			}
			gid := h.gids["alice"]
			if gid == foreign || gid < minUserUID {
				t.Errorf("primary gid = %d, must not be the home's group %d", gid, foreign)
			}
			if h.groups["alice"] != gid {
				t.Errorf("primary gid %d is not the group named alice (%d)", gid, h.groups["alice"])
			}
			if msg := h.sharedIDs(); msg != "" {
				t.Error(msg)
			}
		})
	}

	t.Run("own leftover group -> adopted", func(t *testing.T) {
		h := newFakeHost()
		h.homes["alice"] = [2]int{1001, 1001}
		ensureAll(t, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
		if h.gids["alice"] != 1001 || h.groups["alice"] != 1001 {
			t.Errorf("gid %d, group alice %d; want 1001", h.gids["alice"], h.groups["alice"])
		}
	})
}

// A failed useradd must not leave anything that keeps the next attempt from
// working: the retry gets the same ids and succeeds.
func TestLocalProvisioner_RetryAfterFailedUseradd(t *testing.T) {
	h := newFakeHost()
	p := localOn(h, filepath.Join(t.TempDir(), "ids"))
	h.failUseradd = true
	if err := p.EnsureUser(context.Background(), "alice"); err == nil {
		t.Fatal("expected the injected useradd failure")
	}
	if _, left := h.groups["alice"]; left {
		t.Error("the group of the failed account was left behind")
	}
	ensureAll(t, p, "alice")
	if h.passwd["alice"] != 1000 || h.gids["alice"] != 1000 {
		t.Errorf("ids after retry = %d:%d, want the reserved 1000:1000", h.passwd["alice"], h.gids["alice"])
	}
}

// A group that is already named after the user and that nobody else uses is
// their private group, whatever its number.
func TestLocalProvisioner_ReusesGroupNamedAfterUser(t *testing.T) {
	h := newFakeHost()
	h.groups["alice"] = 1040
	ensureAll(t, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
	if h.gids["alice"] != 1040 {
		t.Errorf("primary gid = %d, want the existing group 1040", h.gids["alice"])
	}
	if h.created("groupadd --gid") {
		t.Errorf("must not create a second group, ran %v", h.ran)
	}
}

func TestLocalProvisioner_IDRangeBounds(t *testing.T) {
	t.Run("last id in range is handed out", func(t *testing.T) {
		h := newFakeHost()
		h.homes["zed"] = [2]int{maxUserID - 2, maxUserID - 2}
		ensureAll(t, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
		if h.passwd["alice"] != maxUserID-1 {
			t.Errorf("uid = %d, want %d", h.passwd["alice"], maxUserID-1)
		}
	})
	t.Run("range full -> refused", func(t *testing.T) {
		h := newFakeHost()
		h.homes["zed"] = [2]int{maxUserID - 1, maxUserID - 1}
		refused(t, h, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
	})
	t.Run("home owned by an id above the range -> refused", func(t *testing.T) {
		h := newFakeHost()
		h.homes["alice"] = [2]int{maxUserID, maxUserID}
		refused(t, h, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
	})
	t.Run("home owned by a system uid -> fresh ids", func(t *testing.T) {
		h := newFakeHost()
		h.homes["alice"] = [2]int{0, 0}
		h.homes["bob"] = [2]int{1002, 1002}
		ensureAll(t, localOn(h, filepath.Join(t.TempDir(), "ids")), "alice")
		if h.passwd["alice"] != 1003 || h.gids["alice"] != 1003 {
			t.Errorf("ids = %d:%d, want fresh 1003:1003", h.passwd["alice"], h.gids["alice"])
		}
	})
}

// Ids are never chosen from a partial picture, and never without a record.
func TestLocalProvisioner_RefusesWithoutFullPicture(t *testing.T) {
	for _, broken := range []string{"getent passwd", "getent group", "find"} {
		t.Run(broken+" fails", func(t *testing.T) {
			h := newFakeHost()
			p := localOn(h, filepath.Join(t.TempDir(), "ids"))
			run := p.Run
			p.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if cmd := strings.TrimSpace(name + " " + strings.Join(args, " ")); cmd == broken || (name == "find" && broken == "find") {
					return nil, errors.New("exit status 1")
				}
				return run(ctx, name, args...)
			}
			refused(t, h, p, "alice")
		})
	}
	t.Run("record cannot be written", func(t *testing.T) {
		h := newFakeHost()
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, h, localOn(h, filepath.Join(blocker, "ids")), "alice")
	})
	t.Run("record is damaged", func(t *testing.T) {
		h := newFakeHost()
		path := filepath.Join(t.TempDir(), "ids")
		if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, h, localOn(h, path), "alice")
	})
}

// An account that already exists is recorded at its next login and let in even
// when the record cannot be used: nothing is being created.
func TestLocalProvisioner_RecordsExistingAccounts(t *testing.T) {
	h := newFakeHost()
	h.passwd["alice"], h.gids["alice"], h.groups["alice"] = 1001, 1001, 1001
	path := filepath.Join(t.TempDir(), "ids")
	ensureAll(t, localOn(h, path), "alice")
	rec, err := (&IDMap{Path: path}).Load()
	if err != nil || rec["alice"] != (IDs{1001, 1001}) {
		t.Errorf("record = %v, %v; want alice 1001:1001", rec, err)
	}

	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ensureAll(t, localOn(h, path), "alice")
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
		if err := m.Put("carol", 1007, 1001); err == nil {
			t.Error("expected an error for a gid another name holds")
		}
	})

	t.Run("a link in place of the file is refused", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "elsewhere")
		if err := os.WriteFile(target, []byte("alice:1001:1001\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "ids")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if got, err := (&IDMap{Path: link}).Load(); err == nil {
			t.Errorf("got %v, want error", got)
		}
	})

	t.Run("a directory others can write is refused", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		loose := &IDMap{Path: filepath.Join(dir, "ids")}
		if err := loose.Put("alice", 1001, 1001); err == nil {
			t.Error("expected Put to refuse the directory")
		}
		if err := os.WriteFile(loose.Path, []byte("alice:1001:1001\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := loose.Load(); err == nil {
			t.Errorf("got %v, want error", got)
		}
	})

	t.Run("bad content is an error, not an empty map", func(t *testing.T) {
		for _, body := range []string{"alice:1001\n", "alice:x:1001\n", "alice:500:1001\n", "Alice:1001:1001\n", "alice:1001:1001\nalice:1002:1002\n", "alice:1001:1001\nbob:1001:1002\n", "alice:1001:1001\nbob:1002:1001\n"} {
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
