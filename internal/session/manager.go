package session

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Manager ensures a per-user virtual DCV session exists. A session is named
// after its owner, so each verified user can only ever reach their own.
type Manager struct {
	Prov Provisioner
	Run  Runner
	// RunOut runs a command and returns its standard output only. It is used
	// where the output is parsed, so a warning on standard error cannot spoil it.
	RunOut Runner
	Log    *slog.Logger
	Limits Limits // per-user resource caps (MU-10); zero value = unlimited

	// closeWait is the pause between checks that a closed session is gone.
	closeWait time.Duration
	// users holds one lock per username, so two requests for the same user are
	// handled one after the other.
	users sync.Map // string -> *sync.Mutex
}

// closeChecks is how many times EnsureSession looks for a closed session to
// disappear before it gives up (about ten seconds with the default closeWait).
const closeChecks = 40

// NewManager wires a Manager. A nil runner uses DefaultRunner, and
// DefaultStdoutRunner where output is parsed; a given runner is used for both.
// A nil logger discards logs.
func NewManager(prov Provisioner, run Runner, log *slog.Logger) *Manager {
	out := run
	if run == nil {
		run, out = DefaultRunner, DefaultStdoutRunner
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Manager{Prov: prov, Run: run, RunOut: out, Log: log, closeWait: 250 * time.Millisecond}
}

// DefaultStdoutRunner runs commands for real and returns standard output only.
func DefaultStdoutRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// lockUser takes the lock for username and returns the function that releases it.
// The wait does not watch the request's context: a CheckSession from the token
// verifier can wait behind an EnsureSession that is closing a session (up to
// closeChecks waits plus the commands), and the connection it belongs to may
// time out meanwhile. That is accepted; the next connection finds the result.
func (m *Manager) lockUser(username string) func() {
	mu, _ := m.users.LoadOrStore(username, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// EnsureSession provisions the user (via the configured backend) and creates a
// virtual session named after them if one isn't already running. A session of
// that name that is not the user's own virtual session is closed first.
// Requests for one user run one at a time. Idempotent —
// safe to call on every connect and after a wake/restart (virtual sessions do
// not survive a dcvserver restart, §12.4). Returns the session id (== username).
func (m *Manager) EnsureSession(ctx context.Context, username string) (string, error) {
	defer m.lockUser(username)()

	if err := m.Prov.EnsureUser(ctx, username); err != nil {
		return "", err
	}
	// Apply per-user resource caps (MU-10). Non-fatal: a limits hiccup must not
	// block the user from logging in.
	if err := ApplyUserLimits(ctx, m.Run, username, m.Limits); err != nil {
		m.Log.Warn("applying user limits failed (non-fatal)", "user", username, "err", err)
	}
	switch state, detail := m.sessionState(ctx, username); state {
	case sessionOwn:
		return username, nil
	case sessionOther:
		// The name is taken by a session that is not this user's own virtual
		// session. The agent only makes virtual sessions named after their
		// owner, so anything else under the name (another owner, a console
		// session) is replaced.
		m.Log.Warn("closing a session that does not belong to the user it is named after", "user", username, "found", detail)
		if err := m.closeSession(ctx, username); err != nil {
			return "", err
		}
	case sessionUnknown:
		// Neither used nor closed: closing would end a desktop that may well be
		// the user's own, and using it would skip the check.
		return "", fmt.Errorf("session %q exists but its description cannot be checked (%s)", username, detail)
	case sessionAbsent:
	}
	// `dcv create-session` must run as root to impersonate the user (§12.4).
	out, err := m.Run(ctx, "dcv", "create-session",
		"--type", "virtual",
		"--owner", username,
		"--user", username,
		username,
	)
	if err != nil {
		return "", fmt.Errorf("create-session for %q: %w (%s)", username, err, out)
	}
	m.Log.Info("created virtual session", "user", username, "backend", m.Prov.Name())
	return username, nil
}

// CheckSession reports whether the session named after username exists and is
// that user's own virtual session. It only reads. The token verifier asks it
// before it lets a connection through.
func (m *Manager) CheckSession(ctx context.Context, username string) error {
	defer m.lockUser(username)()
	switch state, detail := m.sessionState(ctx, username); state {
	case sessionOwn:
		return nil
	case sessionAbsent:
		return fmt.Errorf("no session %q", username)
	case sessionOther:
		return fmt.Errorf("session %q is not the user's own (%s)", username, detail)
	default:
		return fmt.Errorf("session %q cannot be checked (%s)", username, detail)
	}
}

type sessionState int

const (
	sessionAbsent  sessionState = iota // no session with this id
	sessionOwn                         // the user's own virtual session
	sessionOther                       // a session of another owner or type under this id
	sessionUnknown                     // a session whose description lacks the facts to decide
)

// sessionState describes the session named id, from `dcv describe-session -j`.
//
// It is sessionOwn only for a virtual session with that id whose owner, and
// user when stated, is the account the session is named after. It is
// sessionOther when the description states another id, another type, or an
// owner or user that is a different account. Everything else that describe
// returns successfully is sessionUnknown: output that is not one JSON object,
// a missing or empty id, owner or type, or an owner the host cannot resolve.
// detail is for the log.
//
// Any failure of the command counts as "no session". If the session does exist,
// the create that follows fails on the duplicate, so nothing is used unchecked.
func (m *Manager) sessionState(ctx context.Context, id string) (state sessionState, detail string) {
	out, err := m.RunOut(ctx, "dcv", "describe-session", id, "-j")
	if err != nil {
		return sessionAbsent, ""
	}
	// Exact keys only: encoding/json would also match "Owner" or "OWNER".
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(out, &fields); err != nil {
		return sessionUnknown, "not a JSON object"
	}
	text := func(key string) (string, bool) {
		var v string
		raw, ok := fields[key]
		if !ok || json.Unmarshal(raw, &v) != nil || v == "" {
			return "", false
		}
		return v, true
	}
	gotID, okID := text("id")
	owner, okOwner := text("owner")
	typ, okType := text("type")
	if !okID || !okOwner || !okType {
		return sessionUnknown, "id, owner or type missing"
	}
	people := []string{owner}
	if raw, ok := fields["user"]; ok && string(raw) != "null" {
		user, ok := text("user")
		if !ok {
			return sessionUnknown, "user is not a name"
		}
		people = append(people, user)
	}
	detail = fmt.Sprintf("id %q owner %q type %q", gotID, owner, typ)
	if gotID != id || typ != "virtual" {
		return sessionOther, detail
	}
	for _, name := range people {
		switch m.sameAccount(ctx, name, id) {
		case accountSame:
		case accountDifferent:
			return sessionOther, detail
		default:
			return sessionUnknown, fmt.Sprintf("cannot tell whether %q is %q", name, id)
		}
	}
	return sessionOwn, ""
}

type accountMatch int

const (
	accountUnknown accountMatch = iota
	accountSame
	accountDifferent
)

// sameAccount reports whether name, as dcv prints it, is the account username.
// A directory can print one account in several spellings (bob, bob@domain), so
// names that differ are compared by uid. A name the host cannot resolve is
// accountUnknown, never accountDifferent: a session is only closed as someone
// else's when the host says its owner is another account.
func (m *Manager) sameAccount(ctx context.Context, name, username string) accountMatch {
	if name == username {
		return accountSame
	}
	a, aerr := m.uidOf(ctx, name)
	b, berr := m.uidOf(ctx, username)
	switch {
	case aerr != nil || berr != nil:
		return accountUnknown
	case a == b:
		return accountSame
	default:
		return accountDifferent
	}
}

func (m *Manager) uidOf(ctx context.Context, name string) (int, error) {
	// `--` keeps a name that starts with a dash from being read as an option.
	out, err := m.RunOut(ctx, "id", "-u", "--", name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// closeSession closes the session named id and waits until it is gone, so the
// create that follows cannot meet the old session. It looks again right before
// closing and closes only what is still someone else's.
func (m *Manager) closeSession(ctx context.Context, id string) error {
	switch state, detail := m.sessionState(ctx, id); state {
	case sessionAbsent:
		return nil
	case sessionOwn, sessionUnknown:
		return fmt.Errorf("session %q changed while it was being replaced (%s)", id, detail)
	case sessionOther:
	}
	if out, err := m.Run(ctx, "dcv", "close-session", id); err != nil {
		return fmt.Errorf("close-session %q: %w (%s)", id, err, out)
	}
	for range closeChecks {
		if state, _ := m.sessionState(ctx, id); state == sessionAbsent {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.closeWait):
		}
	}
	return fmt.Errorf("session %q is still present after close-session", id)
}
