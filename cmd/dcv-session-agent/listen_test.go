package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// inherited returns a descriptor for a loopback TCP socket that is already
// listening, the way systemd hands one over, and the address it listens on.
func inherited(t *testing.T) (fd uintptr, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.(*net.TCPListener).File() // a duplicate; closing ln leaves it listening
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()
	t.Cleanup(func() { _ = f.Close() })
	return f.Fd(), addr
}

func env(pairs map[string]string) func(string) string {
	return func(k string) string { return pairs[k] }
}

func TestListen_UsesTheSocketItWasGiven(t *testing.T) {
	fd, addr := inherited(t)
	pid := os.Getpid()
	ln, given, err := listen(env(map[string]string{"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": "1"}), pid, fd, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if !given {
		t.Error("expected the inherited socket to be reported as given")
	}
	if ln.Addr().String() != addr {
		t.Errorf("listening on %s, want the inherited %s (not the configured address)", ln.Addr(), addr)
	}

	// It serves: a request to the inherited address is answered.
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	}()
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if body, _ := io.ReadAll(resp.Body); string(body) != "ok" {
		t.Errorf("body = %q", body)
	}
}

// Binding the port itself is for standalone use and has to be asked for.
func TestListen_BindsItselfOnlyWhenAllowed(t *testing.T) {
	pid := os.Getpid()
	other := strconv.Itoa(pid + 1)

	refused := map[string]map[string]string{
		"nothing set":                         {},
		"socket meant for another process":    {"LISTEN_PID": other, "LISTEN_FDS": "1"},
		"self-bind set to something else":     {"DSA_SELF_BIND": "true"},
		"self-bind empty":                     {"DSA_SELF_BIND": ""},
		"handover without a count":            {"LISTEN_PID": strconv.Itoa(pid), "DSA_SELF_BIND": "1"},
		"handover with no sockets":            {"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": "0", "DSA_SELF_BIND": "1"},
		"handover with a negative count":      {"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": "-1", "DSA_SELF_BIND": "1"},
		"self-bind on a non-loopback address": {"DSA_SELF_BIND": "1", "addr": "0.0.0.0:0"},
	}
	for name, vars := range refused {
		t.Run(name+" -> refused", func(t *testing.T) {
			addr := "127.0.0.1:0"
			if a, ok := vars["addr"]; ok {
				addr = a
			}
			if ln, _, err := listen(env(vars), pid, 3, addr); err == nil {
				_ = ln.Close()
				t.Error("expected an error")
			}
		})
	}

	allowed := map[string]map[string]string{
		"asked for":                             {"DSA_SELF_BIND": "1"},
		"asked for, socket for another process": {"DSA_SELF_BIND": "1", "LISTEN_PID": other, "LISTEN_FDS": "1"},
	}
	for name, vars := range allowed {
		t.Run(name+" -> binds", func(t *testing.T) {
			ln, given, err := listen(env(vars), pid, 3, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			if given {
				t.Error("no socket was given")
			}
			if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
				t.Errorf("bound %s", ln.Addr())
			}
		})
	}
}

// A handover the agent cannot use as is must stop it, not make it bind a port
// of its own next to the one that was prepared.
func TestListen_RefusesAHandoverItCannotUse(t *testing.T) {
	pid := os.Getpid()
	mine := func(n string) func(string) string {
		return env(map[string]string{"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": n})
	}

	t.Run("more than one socket", func(t *testing.T) {
		fd, _ := inherited(t)
		if ln, _, err := listen(mine("2"), pid, fd, "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
	t.Run("count is not a number", func(t *testing.T) {
		fd, _ := inherited(t)
		if ln, _, err := listen(mine("one"), pid, fd, "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
	t.Run("descriptor is not a socket", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "plain")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if ln, _, err := listen(mine("1"), pid, f.Fd(), "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
	t.Run("descriptor is closed", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "gone")
		if err != nil {
			t.Fatal(err)
		}
		fd := f.Fd()
		_ = f.Close()
		if ln, _, err := listen(mine("1"), pid, fd, "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
	t.Run("socket is not on loopback", func(t *testing.T) {
		wide, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = wide.Close() }()
		f, err := wide.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if ln, _, err := listen(mine("1"), pid, f.Fd(), "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
	t.Run("socket is not TCP", func(t *testing.T) {
		ul, err := net.Listen("unix", t.TempDir()+"/s")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ul.Close() }()
		f, err := ul.(*net.UnixListener).File()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if ln, _, err := listen(mine("1"), pid, f.Fd(), "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Error("expected an error")
		}
	})
}

// Commands the agent starts must receive neither the listening socket nor the
// variables that describe it. systemd passes the descriptor without the
// close-on-exec flag, so the test clears the flag first, as on a real start.
func TestTakeSocket_NothingCrossesExec(t *testing.T) {
	fd, _ := inherited(t)
	setCloseOnExec(t, fd, false)
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "dcv-session-agent.socket")

	probe := func() string {
		script := fmt.Sprintf(`[ -e /proc/self/fd/%d ] && echo "descriptor open"; env | grep '^LISTEN_'; true`, fd)
		out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if before := probe(); !strings.Contains(before, "descriptor open") || !strings.Contains(before, "LISTEN_FDS=1") {
		t.Fatalf("the test setup does not leak, so it proves nothing: %q", before)
	}

	ln, given, err := takeSocket(fd, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if !given {
		t.Error("expected the passed socket to be used")
	}
	if after := probe(); after != "" {
		t.Errorf("a command started after the handover still sees: %q", after)
	}
}
