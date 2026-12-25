package session

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// DefaultIDMapPath is where the local backend records the ids of the accounts
// it creates. It sits on the home volume because that volume outlives the
// instance while /etc/passwd does not.
const DefaultIDMapPath = homeRoot + "/.dcv-session-agent/ids"

// maxUserID is the exclusive upper bound for ids the agent hands out or records;
// the range above it holds accounts such as nobody.
const maxUserID = 60000

var idMapName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// IDs are the numeric user and primary group of an account.
type IDs struct{ UID, GID int }

func regularID(n int) bool { return n >= minUserUID && n < maxUserID }

// IDMap is the persistent record of which ids belong to which username, one
// `name:uid:gid` line each. An entry is written once, when the account is first
// seen, and never changed, so an account recreated after an instance replace
// gets the ids that own its home whatever order people connect in.
//
// A nil *IDMap holds nothing and records nothing.
type IDMap struct {
	Path string
	mu   sync.Mutex
}

// Load returns every recorded entry. A missing file is an empty map. A file
// that cannot be trusted or parsed is an error, never an empty map, because
// handing out ids without the record is what the record exists to prevent.
func (m *IDMap) Load() (map[string]IDs, error) {
	if m == nil {
		return map[string]IDs{}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load()
}

func (m *IDMap) load() (map[string]IDs, error) {
	out := map[string]IDs{}
	// Trust the file only as a regular file (not a link) that the agent's own
	// user owns and nobody else can write, in a directory of the same kind.
	fi, err := os.Lstat(m.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("id map: checking %s: %w", m.Path, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || !ownedByUs(fi) {
		return nil, fmt.Errorf("id map: %s must be a regular file owned by the agent's user that nobody else can write", m.Path)
	}
	if err := trustedDir(filepath.Dir(m.Path)); err != nil {
		return nil, err
	}
	f, err := os.Open(m.Path)
	if err != nil {
		return nil, fmt.Errorf("id map: opening %s: %w", m.Path, err)
	}
	defer func() { _ = f.Close() }()
	uids, gids := map[int]string{}, map[int]string{}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		parts := strings.Split(text, ":")
		if len(parts) != 3 || !idMapName.MatchString(parts[0]) {
			return nil, fmt.Errorf("id map: %s line %d is not name:uid:gid", m.Path, line)
		}
		uid, uerr := strconv.Atoi(parts[1])
		gid, gerr := strconv.Atoi(parts[2])
		if uerr != nil || gerr != nil || !regularID(uid) || !regularID(gid) {
			return nil, fmt.Errorf("id map: %s line %d has ids outside the regular range", m.Path, line)
		}
		if _, dup := out[parts[0]]; dup {
			return nil, fmt.Errorf("id map: %s line %d repeats %q", m.Path, line, parts[0])
		}
		if other, dup := uids[uid]; dup {
			return nil, fmt.Errorf("id map: %s line %d gives %q the uid of %q", m.Path, line, parts[0], other)
		}
		if other, dup := gids[gid]; dup {
			return nil, fmt.Errorf("id map: %s line %d gives %q the gid of %q", m.Path, line, parts[0], other)
		}
		out[parts[0]], uids[uid], gids[gid] = IDs{uid, gid}, parts[0], parts[0]
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("id map: reading %s: %w", m.Path, err)
	}
	return out, nil
}

// Put records the ids of name. Recording the same ids again is a no-op.
// Different ids for a recorded name, or a uid another name holds, is an error.
func (m *IDMap) Put(name string, uid, gid int) error {
	if m == nil {
		return nil
	}
	if !idMapName.MatchString(name) || !regularID(uid) || !regularID(gid) {
		return fmt.Errorf("id map: refusing to record %q with ids %d:%d", name, uid, gid)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.load()
	if err != nil {
		return err
	}
	if have, ok := all[name]; ok {
		if have == (IDs{uid, gid}) {
			return nil
		}
		return fmt.Errorf("id map: %q is recorded with ids %d:%d, not %d:%d", name, have.UID, have.GID, uid, gid)
	}
	for other, ids := range all {
		if ids.UID == uid {
			return fmt.Errorf("id map: uid %d is recorded for %q", uid, other)
		}
		if ids.GID == gid {
			return fmt.Errorf("id map: gid %d is recorded for %q", gid, other)
		}
	}
	all[name] = IDs{uid, gid}

	dir := filepath.Dir(m.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("id map: creating %s: %w", dir, err)
	}
	if err := trustedDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ids-*")
	if err != nil {
		return fmt.Errorf("id map: creating a temporary file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	w := bufio.NewWriter(tmp)
	for _, n := range slices.Sorted(maps.Keys(all)) {
		_, _ = fmt.Fprintf(w, "%s:%d:%d\n", n, all[n].UID, all[n].GID)
	}
	if err := errors.Join(w.Flush(), tmp.Chmod(0o600), tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("id map: writing %s: %w", tmp.Name(), err)
	}
	if err := os.Rename(tmp.Name(), m.Path); err != nil {
		return fmt.Errorf("id map: replacing %s: %w", m.Path, err)
	}
	// Make the rename itself durable.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// trustedDir requires dir to be a real directory (not a link) that the agent's
// own user owns and nobody else can write.
func trustedDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("id map: checking %s: %w", dir, err)
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 || !ownedByUs(fi) {
		return fmt.Errorf("id map: %s must be a directory owned by the agent's user that nobody else can write", dir)
	}
	return nil
}

// ownedByUs reports whether the file belongs to the user the agent runs as
// (root in production).
func ownedByUs(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
