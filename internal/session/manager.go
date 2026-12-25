package session

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// Manager ensures a per-user virtual DCV session exists. A session is named
// after its owner, so each verified user can only ever reach their own.
type Manager struct {
	Prov   Provisioner
	Run    Runner
	Log    *slog.Logger
	Limits Limits // per-user resource caps (MU-10); zero value = unlimited

	// closeWait is the pause between checks that a closed session is gone.
	closeWait time.Duration
}

// closeChecks is how many times EnsureSession looks for a closed session to
// disappear before it gives up (about ten seconds with the default closeWait).
const closeChecks = 40

// NewManager wires a Manager. A nil runner uses DefaultRunner; a nil logger
// discards logs.
func NewManager(prov Provisioner, run Runner, log *slog.Logger) *Manager {
	if run == nil {
		run = DefaultRunner
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Manager{Prov: prov, Run: run, Log: log, closeWait: 250 * time.Millisecond}
}

// EnsureSession provisions the user (via the configured backend) and creates a
// virtual session named after them if one isn't already running. A session of
// that name that is not the user's own virtual session is closed first. Idempotent —
// safe to call on every connect and after a wake/restart (virtual sessions do
// not survive a dcvserver restart, §12.4). Returns the session id (== username).
func (m *Manager) EnsureSession(ctx context.Context, username string) (string, error) {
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
		// session. Sessions are named after their owner, so it is replaced.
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

type sessionState int

const (
	sessionAbsent  sessionState = iota // no session with this id
	sessionOwn                         // the user's own virtual session
	sessionOther                       // a session of another owner or type under this id
	sessionUnknown                     // a session whose description lacks the facts to decide
)

// sessionState describes the session named id, from `dcv describe-session -j`.
// It is sessionOwn only for a virtual session with that id whose owner is the
// user it is named after, and sessionOther when the description states a
// different id, owner, user or type. A description that cannot be parsed or
// that omits id, owner or type is sessionUnknown. detail is for the log.
func (m *Manager) sessionState(ctx context.Context, id string) (state sessionState, detail string) {
	out, err := m.Run(ctx, "dcv", "describe-session", id, "-j")
	if err != nil {
		return sessionAbsent, ""
	}
	var d struct {
		ID    string  `json:"id"`
		Owner string  `json:"owner"`
		User  *string `json:"user"`
		Type  string  `json:"type"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		return sessionUnknown, "not JSON"
	}
	if d.ID == "" || d.Owner == "" || d.Type == "" {
		return sessionUnknown, "id, owner or type missing"
	}
	if d.ID != id || d.Owner != id || d.Type != "virtual" || (d.User != nil && *d.User != id) {
		return sessionOther, fmt.Sprintf("id %q owner %q type %q", d.ID, d.Owner, d.Type)
	}
	return sessionOwn, ""
}

// closeSession closes the session named id and waits until it is gone, so the
// create that follows cannot meet the old session.
func (m *Manager) closeSession(ctx context.Context, id string) error {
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
