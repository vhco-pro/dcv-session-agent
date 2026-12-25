package main

import (
	"syscall"
	"testing"
)

func setCloseOnExec(t *testing.T, fd uintptr, on bool) {
	t.Helper()
	var flag uintptr
	if on {
		flag = syscall.FD_CLOEXEC
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, flag); errno != 0 {
		t.Fatal(errno)
	}
}
