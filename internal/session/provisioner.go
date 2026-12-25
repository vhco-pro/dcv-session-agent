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
// asymmetry is why account ids are recorded and reused — see chooseIDs.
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
<<<<<<< HEAD
	_, err := p.existing(ctx, username)
	return err
}

// existing returns the uid of an existing regular account that this agent
// created. The error wraps errNoAccount when the host has no such account.
func (p *LocalProvisioner) existing(ctx context.Context, username string) (uid int, err error) {
	out, err := p.Run(ctx, "id", "-u", username)
	if err != nil {
		return 0, fmt.Errorf("local: %q: %w", username, errNoAccount)
=======
	out, err := p.Run(ctx, "id", "-u", username)
	if err != nil {
		return fmt.Errorf("local: %q: %w", username, errNoAccount)
>>>>>>> origin/main
	}
	// Refuse a system/service account (UID < 1000) and any account this agent
	// did not create.
	uid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if perr != nil || uid < minUserUID {
<<<<<<< HEAD
		return 0, fmt.Errorf("local: refusing to use existing non-regular account %q (uid %q)", username, strings.TrimSpace(string(out)))
	}
	groups, err := p.Run(ctx, "id", "-nG", username)
	if err != nil {
		return 0, fmt.Errorf("local: reading groups of %q: %w", username, err)
	}
	if !slices.Contains(strings.Fields(string(groups)), ManagedGroup) {
		return 0, fmt.Errorf("local: refusing to use existing account %q: it is not in group %q", username, ManagedGroup)
	}
	return uid, nil
=======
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
>>>>>>> origin/main
}

// EnsureUser creates the user with a home directory and shell if absent. No
// password is ever set — identity is proven by the AWS token, not a secret
// (spec NF-01).
func (p *LocalProvisioner) EnsureUser(ctx context.Context, username string) error {
<<<<<<< HEAD
	p.mu.Lock()
	defer p.mu.Unlock()

	if uid, err := p.existing(ctx, username); !errors.Is(err, errNoAccount) {
		if err == nil {
			p.record(ctx, username, uid)
		}
=======
	if err := p.CheckUser(ctx, username); !errors.Is(err, errNoAccount) {
>>>>>>> origin/main
		return err // usable as it is (nil), or exists and is refused
	}
	if err := p.ensureManagedGroup(ctx); err != nil {
		return err
	}
<<<<<<< HEAD
	known, err := p.IDs.Load()
	if err != nil {
		return fmt.Errorf("local: %w", err)
	}
	st, err := p.readHostState(ctx)
	if err != nil {
		return err
	}
	ids, notes, err := chooseIDs(username, known, st)
	for _, n := range notes {
		p.Log.Warn(n, "user", username)
	}
	if err != nil {
		return err
	}
	// Record before creating, so a replace between the two cannot lose the ids.
	// A record that cannot be written means no account: ids nobody remembers
	// are what this exists to prevent.
	if err := p.IDs.Put(username, ids.UID, ids.GID); err != nil {
		return fmt.Errorf("local: %w", err)
	}
	// useradd --gid requires the group to exist already. chooseIDs only returns
	// a gid that is free or already this user's own group.
	createdGroup := false
	if _, ok := st.groups[ids.GID]; !ok {
		if out, err := p.Run(ctx, "groupadd", "--gid", strconv.Itoa(ids.GID), "--", username); err != nil {
			return fmt.Errorf("local: groupadd %q: %w (%s)", username, err, out)
		}
		createdGroup = true
=======
	args := []string{"--create-home", "--shell", "/bin/bash", "--groups", ManagedGroup}
	if uid, gid, ok := p.adoptHomeOwner(ctx, username); ok {
		args = append(args, "--uid", uid, "--gid", gid)
>>>>>>> origin/main
	}
	// `--` terminates options so a username can never be parsed as a flag (defense
	// in depth; the identity layer already requires it to start with a letter).
	args := []string{
		"--create-home", "--shell", "/bin/bash", "--groups", ManagedGroup,
		"--uid", strconv.Itoa(ids.UID), "--gid", strconv.Itoa(ids.GID), "--", username,
	}
	if out, err := p.Run(ctx, "useradd", args...); err != nil {
		if createdGroup {
			// Do not leave a group behind that the next attempt would trip over.
			if gout, gerr := p.Run(ctx, "groupdel", "--", username); gerr != nil {
				p.Log.Warn("could not remove the group of a failed account", "user", username, "err", gerr, "out", string(gout))
			}
		}
		return fmt.Errorf("local: useradd %q: %w (%s)", username, err, out)
	}
	p.Log.Info("created local user", "user", username, "uid", ids.UID, "gid", ids.GID)
	return nil
}

<<<<<<< HEAD
// record stores the ids of an existing account that is not in the id map yet,
// so a host that ran an earlier version fills the map before its next replace.
// Best effort: it never blocks the login of an account that is already there.
func (p *LocalProvisioner) record(ctx context.Context, username string, uid int) {
	if p.IDs == nil {
		return
	}
	out, err := p.Run(ctx, "id", "-g", username)
	gid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || perr != nil {
		return
	}
	known, err := p.IDs.Load()
=======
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

// adoptHomeOwner returns the uid/gid that a leftover home directory is already
// owned by, so a recreated account reclaims its own files.
//
// Why this exists: /home is a persistent volume but /etc/passwd is not, so after
// an instance replace `useradd` hands out UIDs in *connect order*. Change who
// logs in first and everyone shifts by one. useradd will not chown an existing
// home (it only warns "the home directory already exists"), so the user lands on
// a home they cannot write and someone else silently inherits their files.
// Adopting the directory's ownership makes the persisted home the source of
// truth and is self-healing for accounts nobody enumerated in advance.
//
// Returns ok=false whenever adoption would be unsafe or pointless; the caller
// then lets useradd pick a UID as before. Adoption is best-effort by design: a
// user who cannot log in at all is worse than one with a shifted UID, so every
// failure path here degrades rather than blocks.
func (p *LocalProvisioner) adoptHomeOwner(ctx context.Context, username string) (uid, gid string, ok bool) {
	home := homeRoot + "/" + username
	out, err := p.Run(ctx, "stat", "-c", "%u:%g", home)
>>>>>>> origin/main
	if err != nil {
		p.Log.Error("could not read account ids", "err", err)
		return
	}
	if have, ok := known[username]; ok {
		if have != (IDs{uid, gid}) {
			p.Log.Warn("account ids differ from the recorded ones", "user", username,
				"uid", uid, "gid", gid, "recordedUID", have.UID, "recordedGID", have.GID)
		}
		return
	}
	if err := p.IDs.Put(username, uid, gid); err != nil {
		p.Log.Warn("could not record account ids", "user", username, "err", err)
	}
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
