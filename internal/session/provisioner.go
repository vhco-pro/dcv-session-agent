// Package session ensures a per-user Linux account, home, and virtual DCV
// session exist on demand — the trigger DCV lacks natively (spec R1 / §12.4),
// since external token auth bypasses PAM and there is no login hook to lazily
// create the session.
package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// minUserUID is the floor for a regular (non-system) account. The agent refuses
// to provision or adopt any account below it, so a username that slipped past the
// identity-mapping guard can never land a colleague in a system/service account.
const minUserUID = 1000

// ManagedGroup marks the accounts this agent created. LocalProvisioner adds
// every account it creates to it and uses an existing account only when it is a
// member, so an account that was on the host for another purpose is never handed
// to a caller with a matching name. To let the agent use an account that was
// created some other way, an administrator adds it to this group.
const ManagedGroup = "dcv-session-agent"

// homeRoot is where user homes live. On the multi-user workstation this is a
// SEPARATE, PERSISTENT volume that outlives the instance, while the OS root
// (including /etc/passwd) is wiped and rebuilt on every instance replace. That
// asymmetry is why account ids are recorded and reused — see idsFor.
const homeRoot = "/home"

// Runner executes a command and returns its combined output. It is the single
// boundary to the OS, injected so the package is fully unit-testable.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// DefaultRunner runs commands for real via os/exec.
func DefaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Provisioner ensures a Linux user (and home) exists for a verified identity.
// Two implementations ship and are interchangeable (spec ADR-4 / D1):
//   - LocalProvisioner — creates users on demand; no directory dependency.
//   - SSSDProvisioner  — resolves users from a joined directory; never creates.
type Provisioner interface {
	// EnsureUser makes username a usable local account with a home directory.
	EnsureUser(ctx context.Context, username string) error
	// CheckUser reports whether username is an account EnsureUser would use as
	// it is. It only reads: it never creates or changes an account.
	CheckUser(ctx context.Context, username string) error
	// Name is the backend identifier ("local" | "sssd").
	Name() string
}

// LocalProvisioner creates local users on demand. The org-agnostic default.
type LocalProvisioner struct {
	Run Runner
	Log *slog.Logger
	// IDs records the ids of every account, on the volume that holds the homes.
	IDs *IDMap

	mu sync.Mutex // one account is created at a time, so two never get the same ids
}

func (p *LocalProvisioner) Name() string { return "local" }

// errNoAccount means the host has no account of that name.
var errNoAccount = errors.New("no such account")

// CheckUser accepts an existing regular account that this agent created.
func (p *LocalProvisioner) CheckUser(ctx context.Context, username string) error {
	out, err := p.Run(ctx, "id", "-u", username)
	if err != nil {
		return fmt.Errorf("local: %q: %w", username, errNoAccount)
	}
	// Refuse a system/service account (UID < 1000) and any account this agent
	// did not create.
	uid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if perr != nil || uid < minUserUID {
		return fmt.Errorf("local: refusing to use existing non-regular account %q (uid %q)", username, strings.TrimSpace(string(out)))
	}
	groups, err := p.Run(ctx, "id", "-nG", username)
	if err != nil {
		return fmt.Errorf("local: reading groups of %q: %w", username, err)
	}
	if !slices.Contains(strings.Fields(string(groups)), ManagedGroup) {
		return fmt.Errorf("local: refusing to use existing account %q: it is not in group %q", username, ManagedGroup)
	}
	return nil
}

// EnsureUser creates the user with a home directory and shell if absent. No
// password is ever set — identity is proven by the AWS token, not a secret
// (spec NF-01).
func (p *LocalProvisioner) EnsureUser(ctx context.Context, username string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.CheckUser(ctx, username); !errors.Is(err, errNoAccount) {
		if err == nil {
			p.record(ctx, username)
		}
		return err // usable as it is (nil), or exists and is refused
	}
	if err := p.ensureManagedGroup(ctx); err != nil {
		return err
	}
	ids, err := p.idsFor(ctx, username)
	if err != nil {
		return err
	}
	// useradd --gid requires the group to exist already.
	if _, err := p.Run(ctx, "getent", "group", strconv.Itoa(ids.GID)); err != nil {
		if out, err := p.Run(ctx, "groupadd", "--gid", strconv.Itoa(ids.GID), "--", username); err != nil {
			return fmt.Errorf("local: groupadd %q: %w (%s)", username, err, out)
		}
	}
	// `--` terminates options so a username can never be parsed as a flag (defense
	// in depth; the identity layer already requires it to start with a letter).
	args := []string{
		"--create-home", "--shell", "/bin/bash", "--groups", ManagedGroup,
		"--uid", strconv.Itoa(ids.UID), "--gid", strconv.Itoa(ids.GID), "--", username,
	}
	if out, err := p.Run(ctx, "useradd", args...); err != nil {
		return fmt.Errorf("local: useradd %q: %w (%s)", username, err, out)
	}
	if err := p.IDs.Put(username, ids.UID, ids.GID); err != nil {
		// The account exists and is usable; the next call records it again.
		p.Log.Error("could not record account ids", "user", username, "err", err)
	}
	p.Log.Info("created local user", "user", username, "uid", ids.UID, "gid", ids.GID)
	return nil
}

// record stores the ids of an existing account that is not in the id map yet,
// so a host that ran an earlier version fills the map before its next replace.
// Best effort: it never blocks a login.
func (p *LocalProvisioner) record(ctx context.Context, username string) {
	if p.IDs == nil {
		return
	}
	out, err := p.Run(ctx, "id", "-u", username)
	uid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || perr != nil {
		return
	}
	known, err := p.IDs.Load()
	if err != nil {
		p.Log.Error("could not read account ids", "err", err)
		return
	}
	if have, ok := known[username]; ok {
		if have.UID != uid {
			p.Log.Warn("account uid differs from the recorded one", "user", username, "uid", uid, "recorded", have.UID)
		}
		return
	}
	out, err = p.Run(ctx, "id", "-g", username)
	gid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || perr != nil {
		return
	}
	if err := p.IDs.Put(username, uid, gid); err != nil {
		p.Log.Warn("could not record account ids", "user", username, "err", err)
	}
}

// idsFor decides the uid and primary gid of an account that is about to be
// created, so that it owns its own home and nobody else's.
//
// Why this exists: /home is a persistent volume but /etc/passwd is not, so after
// an instance replace `useradd` would hand out UIDs in *connect order*, and
// useradd does not chown a home that already exists. The account would land on
// a home it cannot write while another account owns its files.
//
// In order: the ids recorded for the name; else the ids that own its leftover
// home; else fresh ids above every id that is in use, recorded or owns a
// directory under /home. It refuses when the ids it must use belong to another
// account, because a second account with those ids would own that home too.
func (p *LocalProvisioner) idsFor(ctx context.Context, username string) (IDs, error) {
	known, err := p.IDs.Load()
	if err != nil {
		return IDs{}, fmt.Errorf("local: %w", err)
	}
	if ids, ok := known[username]; ok {
		if err := p.requireFreeUID(ctx, username, ids.UID); err != nil {
			return IDs{}, err
		}
		return ids, nil
	}
	home := homeRoot + "/" + username
	if out, err := p.Run(ctx, "stat", "-c", "%u:%g", home); err == nil {
		owner, group, _ := strings.Cut(strings.TrimSpace(string(out)), ":")
		uid, uerr := strconv.Atoi(owner)
		gid, gerr := strconv.Atoi(group)
		if uerr == nil && regularID(uid) {
			for other, ids := range known {
				if ids.UID == uid {
					return IDs{}, fmt.Errorf("local: refusing to create %q: %s is owned by uid %d, which is recorded for %q", username, home, uid, other)
				}
			}
			if err := p.requireFreeUID(ctx, username, uid); err != nil {
				return IDs{}, err
			}
			if gerr != nil || !regularID(gid) {
				// Never make a system group the primary group because a home carries it.
				p.Log.Warn("home has a non-regular group; using a new one", "user", username, "home", home, "gid", group)
				if gid, err = p.freeID(ctx, known); err != nil {
					return IDs{}, err
				}
			}
			p.Log.Info("adopting ids from persisted home", "user", username, "home", home, "uid", uid, "gid", gid)
			return IDs{uid, gid}, nil
		}
		// A home owned by a system uid is never adopted: the account gets fresh ids.
		p.Log.Warn("not adopting home ownership", "user", username, "uid", owner, "reason", "not a regular uid")
	}

	n, err := p.freeID(ctx, known)
	if err != nil {
		return IDs{}, err
	}
	return IDs{n, n}, nil
}

// requireFreeUID fails when an account already holds uid.
func (p *LocalProvisioner) requireFreeUID(ctx context.Context, username string, uid int) error {
	if _, err := p.Run(ctx, "getent", "passwd", strconv.Itoa(uid)); err == nil {
		return fmt.Errorf("local: refusing to create %q: its uid %d is held by another account", username, uid)
	}
	return nil
}

// freeID returns a number that is free as both a uid and a gid: one above the
// highest regular id found in the account and group databases, in the id map
// and as owner or group of a directory directly under /home.
func (p *LocalProvisioner) freeID(ctx context.Context, known map[string]IDs) (int, error) {
	highest := minUserUID - 1
	see := func(field string) {
		if n, err := strconv.Atoi(strings.TrimSpace(field)); err == nil && regularID(n) && n > highest {
			highest = n
		}
	}
	for _, ids := range known {
		see(strconv.Itoa(ids.UID))
		see(strconv.Itoa(ids.GID))
	}
	// Both databases must be readable: a guess here could reuse a live id.
	passwd, err := p.Run(ctx, "getent", "passwd")
	if err != nil {
		return 0, fmt.Errorf("local: listing accounts: %w", err)
	}
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) > 3 {
			see(f[2])
			see(f[3])
		}
	}
	group, err := p.Run(ctx, "getent", "group")
	if err != nil {
		return 0, fmt.Errorf("local: listing groups: %w", err)
	}
	for line := range strings.SplitSeq(string(group), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 {
			see(f[2])
		}
	}
	homes, err := p.Run(ctx, "find", homeRoot, "-mindepth", "1", "-maxdepth", "1", "-printf", `%U:%G\n`)
	if err != nil {
		return 0, fmt.Errorf("local: listing owners under %s: %w (%s)", homeRoot, err, homes)
	}
	for line := range strings.SplitSeq(string(homes), "\n") {
		u, g, _ := strings.Cut(line, ":")
		see(u)
		see(g)
	}
	if !regularID(highest + 1) {
		return 0, fmt.Errorf("local: no free id below %d", maxUserID)
	}
	return highest + 1, nil
}

// ensureManagedGroup creates ManagedGroup if the host does not have it yet.
func (p *LocalProvisioner) ensureManagedGroup(ctx context.Context) error {
	if _, err := p.Run(ctx, "getent", "group", ManagedGroup); err == nil {
		return nil
	}
	out, err := p.Run(ctx, "groupadd", "--system", "--", ManagedGroup)
	if err == nil {
		return nil
	}
	// Another request may have created it in the meantime.
	if _, gerr := p.Run(ctx, "getent", "group", ManagedGroup); gerr == nil {
		return nil
	}
	return fmt.Errorf("local: groupadd %q: %w (%s)", ManagedGroup, err, out)
}

// SSSDProvisioner resolves users from a joined directory (AWS IAM Identity
// Center / Managed AD via SSSD). It validates that the user resolves; it never
// creates accounts. Homes are provisioned by pam_mkhomedir/oddjobd in directory
// setups.
type SSSDProvisioner struct {
	Run Runner
	Log *slog.Logger
}

func (p *SSSDProvisioner) Name() string { return "sssd" }

// CheckUser is the same test as EnsureUser: the directory must resolve the user.
func (p *SSSDProvisioner) CheckUser(ctx context.Context, username string) error {
	return p.EnsureUser(ctx, username)
}

func (p *SSSDProvisioner) EnsureUser(ctx context.Context, username string) error {
	if _, err := p.Run(ctx, "getent", "passwd", username); err != nil {
		return fmt.Errorf("sssd: user %q does not resolve via the directory: %w", username, err)
	}
	return nil
}

// DetectProvisioner picks the backend per spec D1: a directory-joined host
// (SSSD active) → sssd; otherwise → local. Overridable by config.
func DetectProvisioner(ctx context.Context, run Runner, log *slog.Logger) Provisioner {
	if _, err := run(ctx, "systemctl", "is-active", "--quiet", "sssd"); err == nil {
		log.Info("provisioning backend auto-detected", "backend", "sssd")
		return &SSSDProvisioner{Run: run, Log: log}
	}
	log.Info("provisioning backend auto-detected", "backend", "local")
	return &LocalProvisioner{Run: run, Log: log, IDs: &IDMap{Path: DefaultIDMapPath}}
}
