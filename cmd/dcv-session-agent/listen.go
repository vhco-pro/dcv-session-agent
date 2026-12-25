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

// takeSocket does the handover for the real process: it picks the listener from
// the environment and then removes the LISTEN_* variables. Together with the
// close-on-exec flag that listen sets, this keeps the socket and its description
// away from every command the agent starts. main calls it before anything else.
func takeSocket(fd uintptr, addr string) (ln net.Listener, given bool, err error) {
	ln, given, err = listen(os.Getenv, os.Getpid(), fd, addr)
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(v)
	}
	return ln, given, err
}

// listen returns the listener the agent serves on.
//
// When the service manager passed a socket (LISTEN_PID names this process),
// exactly one must have been passed, and it must be a TCP listener on a
// loopback address. given is true and addr is ignored. The socket unit binds
// the port early in boot and holds it while the service restarts, so no other
// process on the host can take the port.
//
// Without a passed socket the agent refuses to start, unless DSA_SELF_BIND=1
// asks it to bind addr itself, which must be a loopback address. That is for
// running the agent by hand; nothing holds the port for it then.
func listen(getenv func(string) string, pid int, fd uintptr, addr string) (ln net.Listener, given bool, err error) {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		if getenv("DSA_SELF_BIND") != "1" {
			return nil, false, fmt.Errorf("no socket was passed: start the agent from dcv-session-agent.socket, or set DSA_SELF_BIND=1 to let it bind %s itself", addr)
		}
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return nil, false, err
		}
		if err := requireLoopback(ln); err != nil {
			_ = ln.Close()
			return nil, false, err
		}
		return ln, false, nil
	}
	if n, err := strconv.Atoi(getenv("LISTEN_FDS")); err != nil || n != 1 {
		return nil, false, fmt.Errorf("expected one passed socket, LISTEN_FDS is %q", getenv("LISTEN_FDS"))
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
	if err := requireLoopback(ln); err != nil {
		_ = ln.Close()
		return nil, false, fmt.Errorf("passed socket: %w", err)
	}
	return ln, true, nil
}

// requireLoopback accepts only a TCP listener bound to a loopback address. The
// request filter in main refuses other peers anyway; this refuses to accept
// their connections at all.
func requireLoopback(ln net.Listener) error {
	a, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("%s socket %s is not a TCP listener", ln.Addr().Network(), ln.Addr())
	}
	if !a.IP.IsLoopback() {
		return fmt.Errorf("%s is not a loopback address", a)
	}
	return nil
}
