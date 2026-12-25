package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
)

// firstPassedFD is the descriptor of the first socket systemd passes to a
// service started from a socket unit (sd_listen_fds(3)).
const firstPassedFD = 3

// listen returns the listener the agent serves on.
//
// When the service manager passed a socket (LISTEN_PID names this process and
// LISTEN_FDS is 1), that socket is used and given is true. The socket unit
// binds the port early in boot and keeps it bound while the service restarts,
// so no other process on the host can take the port. addr is ignored then.
//
// Otherwise the agent binds addr itself. A handover that cannot be used (more
// than one socket, not a TCP listener) is an error rather than a reason to
// bind another port.
func listen(getenv func(string) string, pid int, fd uintptr, addr string) (ln net.Listener, given bool, err error) {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		ln, err = net.Listen("tcp", addr)
		return ln, false, err
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	if err != nil {
		return nil, false, fmt.Errorf("LISTEN_FDS is not a number: %q", getenv("LISTEN_FDS"))
	}
	if n == 0 {
		ln, err = net.Listen("tcp", addr)
		return ln, false, err
	}
	if n != 1 {
		return nil, false, fmt.Errorf("expected one passed socket, got %d", n)
	}
	// The commands the agent runs must not get the listening socket.
	syscall.CloseOnExec(int(fd))
	// net.FileListener works on a duplicate of what it is given, so hand it a
	// duplicate of our own and leave the passed descriptor alone.
	dup, err := syscall.Dup(int(fd))
	if err != nil {
		return nil, false, fmt.Errorf("passed socket: bad descriptor %d: %w", fd, err)
	}
	syscall.CloseOnExec(dup)
	f := os.NewFile(uintptr(dup), "passed socket")
	defer func() { _ = f.Close() }()
	ln, err = net.FileListener(f)
	if err != nil {
		return nil, false, fmt.Errorf("passed socket: %w", err)
	}
	if _, ok := ln.(*net.TCPListener); !ok {
		_ = ln.Close()
		return nil, false, fmt.Errorf("passed socket is %s, not a TCP listener", ln.Addr().Network())
	}
	return ln, true, nil
}
