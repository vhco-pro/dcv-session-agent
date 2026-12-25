package main

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"github.com/vhco-pro/dcv-session-agent/internal/identity"
	"github.com/vhco-pro/dcv-session-agent/internal/session"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

// status is the resolved runtime configuration, printed by `dcv-session-agent --status`
// so an operator can see what was auto-detected vs configured (spec §11 / AC-16).
type status struct {
	Version      string
	Platform     string
	Addr         string
	Provisioning string
	IdleTimeout  time.Duration
	IdleInterval time.Duration
	Accounts     string
	RolePattern  string
}

func resolveStatus(ctx context.Context) status {
	prov := session.DetectProvisioner(ctx, session.DefaultRunner, slog.New(slog.DiscardHandler))
	return status{
		Version:      version,
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		Addr:         getenv("DSA_ADDR", "127.0.0.1:8444"),
		Provisioning: prov.Name(),
		IdleTimeout:  getDuration("DSA_IDLE_TIMEOUT", 30*time.Minute),
		IdleInterval: getDuration("DSA_IDLE_INTERVAL", time.Minute),
		Accounts:     getenv("DSA_ALLOWED_ACCOUNTS", "this instance's account"),
		RolePattern:  getenv("DSA_ALLOWED_ROLE_PATTERN", identity.DefaultRolePattern),
	}
}

func (s status) String() string {
	idle := "disabled"
	if s.IdleTimeout > 0 {
		idle = fmt.Sprintf("%s (poll every %s)", s.IdleTimeout, s.IdleInterval)
	}
	return fmt.Sprintf(`dcv-session-agent %s (%s)
  listen:        %s
  provisioning:  %s   (auto-detected; override DSA_PROVISIONING)
  idle-stop:     %s
  callers:       accounts %s, roles matching %s
`, s.Version, s.Platform, s.Addr, s.Provisioning, idle, s.Accounts, s.RolePattern)
}
