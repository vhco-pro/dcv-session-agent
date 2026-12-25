package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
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

func TestListen_BindsItselfWithoutASocket(t *testing.T) {
	pid := os.Getpid()
	cases := map[string]map[string]string{
		"nothing set":               {},
		"meant for another process": {"LISTEN_PID": strconv.Itoa(pid + 1), "LISTEN_FDS": "1"},
		"no sockets passed":         {"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": "0"},
	}
	for name, vars := range cases {
		t.Run(name, func(t *testing.T) {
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

// Commands the agent starts must not receive the listening socket.
func TestListen_InheritedSocketIsNotPassedOn(t *testing.T) {
	fd, _ := inherited(t)
	pid := os.Getpid()
	ln, _, err := listen(env(map[string]string{"LISTEN_PID": strconv.Itoa(pid), "LISTEN_FDS": "1"}), pid, fd, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if !closeOnExec(t, fd) {
		t.Error("the inherited descriptor must be close-on-exec")
	}
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
}
