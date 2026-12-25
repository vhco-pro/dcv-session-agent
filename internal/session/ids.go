package session

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// homeDir is a directory directly under /home and the ids that own it.
type homeDir struct {
	name     string
	uid, gid int
}

// hostState is what the host says about ids at one moment: the account and
// group databases and the owners of the directories under /home.
type hostState struct {
	users      map[int]string // uid -> account name
	userGIDs   map[int]string // primary gid -> an account that has it
	groups     map[int]string // gid -> group name
	groupNames map[string]int // group name -> gid
	homes      []homeDir
}

// readHostState lists accounts, groups and home owners. Every listing must
// succeed: an id chosen from a partial picture could belong to someone.
func (p *LocalProvisioner) readHostState(ctx context.Context) (hostState, error) {
	st := hostState{
		users: map[int]string{}, userGIDs: map[int]string{},
		groups: map[int]string{}, groupNames: map[string]int{},
	}
	passwd, err := p.Run(ctx, "getent", "passwd")
	if err != nil {
		return st, fmt.Errorf("local: listing accounts: %w", err)
	}
	for line := range strings.SplitSeq(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			st.users[uid] = f[0]
		}
		if gid, err := strconv.Atoi(f[3]); err == nil {
			st.userGIDs[gid] = f[0]
		}
	}
	group, err := p.Run(ctx, "getent", "group")
	if err != nil {
		return st, fmt.Errorf("local: listing groups: %w", err)
	}
	for line := range strings.SplitSeq(string(group), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if gid, err := strconv.Atoi(f[2]); err == nil {
			st.groups[gid], st.groupNames[f[0]] = f[0], gid
		}
	}
	homes, err := p.Run(ctx, "find", homeRoot, "-mindepth", "1", "-maxdepth", "1", "-printf", `%U:%G:%f\n`)
	if err != nil {
		return st, fmt.Errorf("local: listing owners under %s: %w (%s)", homeRoot, err, homes)
	}
	for line := range strings.SplitSeq(string(homes), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		uid, uerr := strconv.Atoi(f[0])
		gid, gerr := strconv.Atoi(f[1])
		if uerr != nil || gerr != nil {
			continue
		}
		st.homes = append(st.homes, homeDir{name: f[2], uid: uid, gid: gid})
	}
	return st, nil
}

func (st hostState) home(name string) (homeDir, bool) {
	for _, h := range st.homes {
		if h.name == name {
			return h, true
		}
	}
	return homeDir{}, false
}

// chooseIDs decides the uid and primary gid of an account that is about to be
// created, so that it owns its own home and nobody else's.
//
// Why this exists: /home is a persistent volume but /etc/passwd is not, so after
// an instance replace `useradd` would hand out UIDs in *connect order*, and
// useradd does not chown a home that already exists. The account would land on
// a home it cannot write while another account owns its files.
//
// In order: the ids recorded for the name; else the ids that own its leftover
// home; else fresh ids above every id that is live, recorded, or owns a
// directory under /home. It refuses whenever the uid it would have to use is
// held by another account, recorded for another name, or owns another
// directory under /home: a second holder of that uid would own those files too.
// notes are for the log.
func chooseIDs(username string, known map[string]IDs, st hostState) (ids IDs, notes []string, err error) {
	refuse := func(format string, a ...any) (IDs, []string, error) {
		return IDs{}, notes, fmt.Errorf("local: refusing to create %q: "+format, append([]any{username}, a...)...)
	}
	// uidConflict names what else holds uid, or "".
	uidConflict := func(uid int) string {
		if holder, ok := st.users[uid]; ok {
			return fmt.Sprintf("uid %d is held by account %q", uid, holder)
		}
		for other, rec := range known {
			if other != username && rec.UID == uid {
				return fmt.Sprintf("uid %d is recorded for %q", uid, other)
			}
		}
		for _, h := range st.homes {
			if h.name != username && h.uid == uid {
				return fmt.Sprintf("uid %d also owns %s/%s", uid, homeRoot, h.name)
			}
		}
		return ""
	}
	// gidFree reports whether gid can be this user's private group: nobody
	// else's by record, by name, as a primary group or as group of a home.
	gidFree := func(gid int) bool {
		if !regularID(gid) {
			return false
		}
		if name, ok := st.groups[gid]; ok && name != username {
			return false
		}
		if holder, ok := st.userGIDs[gid]; ok && holder != username {
			return false
		}
		for other, rec := range known {
			if other != username && rec.GID == gid {
				return false
			}
		}
		for _, h := range st.homes {
			if h.name != username && h.gid == gid {
				return false
			}
		}
		return true
	}
	fresh := func() (int, error) {
		highest := minUserUID - 1
		see := func(n int) {
			if regularID(n) && n > highest {
				highest = n
			}
		}
		for _, rec := range known {
			see(rec.UID)
			see(rec.GID)
		}
		for uid := range st.users {
			see(uid)
		}
		for gid := range st.userGIDs {
			see(gid)
		}
		for gid := range st.groups {
			see(gid)
		}
		for _, h := range st.homes {
			see(h.uid)
			see(h.gid)
		}
		if !regularID(highest + 1) {
			return 0, fmt.Errorf("local: no free id below %d", maxUserID)
		}
		return highest + 1, nil
	}
	// privateGID is a group for this user alone: the one already named after
	// them when nobody else uses it, else a fresh number.
	privateGID := func(fallback int) int {
		if gid, ok := st.groupNames[username]; ok && gidFree(gid) {
			return gid
		}
		return fallback
	}

	own, hasHome := st.home(username)

	if rec, ok := known[username]; ok {
		if c := uidConflict(rec.UID); c != "" {
			return refuse("its recorded %s", c)
		}
		if name, ok := st.groups[rec.GID]; ok && name != username {
			return refuse("its recorded gid %d is group %q", rec.GID, name)
		}
		if hasHome && own.uid != rec.UID {
			notes = append(notes, fmt.Sprintf("%s/%s is owned by uid %d, not the recorded %d", homeRoot, username, own.uid, rec.UID))
		}
		return rec, notes, nil
	}

	n, ferr := fresh()
	if hasHome && own.uid >= maxUserID {
		return refuse("%s/%s is owned by uid %d, which is outside the range for accounts", homeRoot, username, own.uid)
	}
	if hasHome && regularID(own.uid) {
		if c := uidConflict(own.uid); c != "" {
			return refuse("%s/%s is owned by uid %d, and %s", homeRoot, username, own.uid, c)
		}
		gid := own.gid
		if !gidFree(gid) {
			// Never take a system group or someone else's group as the primary
			// group because a home carries it.
			if ferr != nil {
				return IDs{}, notes, ferr
			}
			gid = privateGID(n)
			notes = append(notes, fmt.Sprintf("%s/%s has group %d, which is not this user's own; using gid %d", homeRoot, username, own.gid, gid))
		}
		notes = append(notes, fmt.Sprintf("adopting uid %d gid %d from %s/%s", own.uid, gid, homeRoot, username))
		return IDs{own.uid, gid}, notes, nil
	}
	if hasHome {
		// A home owned by a system uid is never adopted: the account gets fresh ids.
		notes = append(notes, fmt.Sprintf("not adopting %s/%s: uid %d is not a regular uid", homeRoot, username, own.uid))
	}
	if ferr != nil {
		return IDs{}, notes, ferr
	}
	return IDs{n, privateGID(n)}, notes, nil
}
