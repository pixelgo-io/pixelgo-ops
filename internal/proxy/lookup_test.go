package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

// The case this exists for, and it is the common one rather than an edge.
//
// nft lives in /usr/sbin, Debian puts that directory on root's PATH and
// nobody else's, and `check` is the command people run before they have root.
// So exec.LookPath said "not installed" about a package that was installed,
// and the remedy told them to install it again.
func TestAToolInSbinIsFoundWithoutItBeingOnPath(t *testing.T) {
	sbin := t.TempDir()
	tool := filepath.Join(sbin, "pxfake")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	old := sbinDirs
	sbinDirs = []string{sbin}
	t.Cleanup(func() { sbinDirs = old })

	// Nothing on PATH, so only the sbin lookup can succeed.
	t.Setenv("PATH", "")

	got, err := lookTool("pxfake")
	if err != nil {
		t.Fatalf("a tool present in sbin was reported missing: %v", err)
	}
	if got != tool {
		t.Errorf("got %q, want %q", got, tool)
	}
}

// PATH still wins, and the result is a full path either way - callers exec
// what was found, and a lookup that returns a bare name would let the check
// pass while the command that follows it fails.
func TestPathIsSearchedFirstAndTheResultIsAFullPath(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "pxfake")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	got, err := lookTool("pxfake")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got) {
		t.Errorf("got %q, which is not an absolute path", got)
	}
	if got != tool {
		t.Errorf("got %q, want %q", got, tool)
	}
}

func TestAnAbsentToolIsStillAnError(t *testing.T) {
	old := sbinDirs
	sbinDirs = []string{t.TempDir()}
	t.Cleanup(func() { sbinDirs = old })
	t.Setenv("PATH", "")

	if _, err := lookTool("px-no-such-tool"); err == nil {
		t.Error("a tool that does not exist was found")
	}
}

// A data file that happens to share a tool's name is not the tool.
func TestANonExecutableFileIsNotATool(t *testing.T) {
	sbin := t.TempDir()
	if err := os.WriteFile(filepath.Join(sbin, "pxfake"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := sbinDirs
	sbinDirs = []string{sbin}
	t.Cleanup(func() { sbinDirs = old })
	t.Setenv("PATH", "")

	if _, err := lookTool("pxfake"); err == nil {
		t.Error("a non-executable file was taken for a tool")
	}
}

// A directory named like the tool is not the tool either.
func TestADirectoryIsNotATool(t *testing.T) {
	sbin := t.TempDir()
	if err := os.Mkdir(filepath.Join(sbin, "pxfake"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := sbinDirs
	sbinDirs = []string{sbin}
	t.Cleanup(func() { sbinDirs = old })
	t.Setenv("PATH", "")

	if _, err := lookTool("pxfake"); err == nil {
		t.Error("a directory was taken for a tool")
	}
}

// And the real thing, on the machine the tests run on: if nftables is
// installed at all, Available must not say it is missing - whoever is running.
func TestNftablesIsNotReportedMissingWhenItIsInstalled(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		t.Skip("nft is not in /usr/sbin on this machine")
	}
	// The PATH of an ordinary Debian user: no sbin anywhere.
	t.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")

	if _, err := lookTool("nft"); err != nil {
		t.Errorf("nft is in /usr/sbin and was still not found: %v", err)
	}
}
