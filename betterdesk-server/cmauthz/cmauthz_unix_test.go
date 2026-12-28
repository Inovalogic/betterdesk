//go:build unix

package cmauthz

// CMBetterDesk: POSIX-only file-system tests (symlink, FIFO).

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadAuthFileRejectsSymlinkAndSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "real.auth")
	if err := os.WriteFile(outside, []byte(authDoc{requestID: "Q1", id: "ABCDEF", uuid: []byte{1}, pk: []byte{2}, expires: 2_000_000_000}.json()), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ABCDEF.auth")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthFile(link, "ABCDEF"); err == nil {
		t.Fatal("symlinked authorization accepted")
	}
	if err := os.Mkdir(filepath.Join(dir, "DIRDIR.auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthFile(filepath.Join(dir, "DIRDIR.auth"), "DIRDIR"); err == nil {
		t.Fatal("directory accepted")
	}
	fifo := filepath.Join(dir, "FIFOFI.auth")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := readAuthFile(fifo, "FIFOFI"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}
