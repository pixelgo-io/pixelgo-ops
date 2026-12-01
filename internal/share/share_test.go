package share

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Mounting needs root, and most of this file does. The parts that do not - the
// naming, and the refusal to use one path for both - run anywhere, because
// they are the ones somebody will break while reading the rest.
func needsRoot(t *testing.T) {
	t.Helper()
	if _, err := lookTool("mount"); err != nil {
		t.Skip("mount is not available")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: it makes bind mounts")
	}
}

func TestTheViewIsNotTheSource(t *testing.T) {
	r := NewReadOnly("/srv/pixelgo-ops")
	if r.View == r.Source {
		t.Fatal("the view and the source are the same path")
	}
	if !strings.HasPrefix(r.View, r.Source) {
		t.Errorf("the view %q is not beside the source %q", r.View, r.Source)
	}
	// Beside, not inside: a view under its own source appears in the guest's
	// listing of it, and a recursive bind is confusing exactly when somebody
	// is already confused.
	if strings.HasPrefix(r.View, r.Source+"/") {
		t.Errorf("the view %q is inside the source", r.View)
	}
}

func TestMountRefusesWhenSourceAndViewAreTheSame(t *testing.T) {
	dir := t.TempDir()
	r := &ReadOnly{Source: dir, View: dir}
	err := r.Mount()
	if err == nil {
		t.Fatal("mounting a directory over itself was accepted")
	}
	if !strings.Contains(err.Error(), "writable") {
		t.Errorf("the error does not say why: %v", err)
	}
}

func TestMountRefusesAMissingSource(t *testing.T) {
	r := NewReadOnly(filepath.Join(t.TempDir(), "absent"))
	if err := r.Mount(); err == nil {
		t.Error("a missing source was mounted")
	}
}

// --- the guarantee itself ---------------------------------------------------

func setup(t *testing.T) *ReadOnly {
	t.Helper()
	needsRoot(t)

	src := filepath.Join(t.TempDir(), "ops")
	if err := os.MkdirAll(filepath.Join(src, "approved"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "rules.md"), []byte("a rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := NewReadOnly(src)
	if err := r.Mount(); err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(func() {
		if err := r.Unmount(); err != nil {
			t.Errorf("unmount: %v", err)
		}
	})
	return r
}

// The guarantee, stated as a test: nothing can be written through the view,
// and the host can still write through the source.
//
// This is what the approval mechanism rests on. An agent that can write to
// approved/ approves its own requests.
func TestTheViewRefusesWritesAndTheSourceDoesNot(t *testing.T) {
	r := setup(t)

	// Through the view: refused.
	if err := os.WriteFile(filepath.Join(r.View, "approved", "x"), []byte("y"), 0o644); err == nil {
		t.Error("a write through the read-only view succeeded")
	}
	if err := os.Remove(filepath.Join(r.View, "rules.md")); err == nil {
		t.Error("a delete through the read-only view succeeded")
	}
	if err := os.WriteFile(filepath.Join(r.View, "new"), []byte("y"), 0o644); err == nil {
		t.Error("creating a file through the read-only view succeeded")
	}

	// Through the source: allowed. This half matters as much - the host
	// approves by writing to approved/, and a fix that took that away would
	// have broken the mechanism it was protecting.
	if err := os.WriteFile(filepath.Join(r.Source, "approved", "req-1"), []byte("ok"), 0o644); err != nil {
		t.Errorf("the host cannot write to its own directory: %v", err)
	}

	// And what the host wrote is visible through the view, or the guest
	// cannot read an approval that was granted.
	if b, err := os.ReadFile(filepath.Join(r.View, "approved", "req-1")); err != nil {
		t.Errorf("the guest cannot read what the host approved: %v", err)
	} else if string(b) != "ok" {
		t.Errorf("read %q through the view, host wrote %q", b, "ok")
	}
}

// Reopening through /proc/self/fd does not escape the mount's flag. Checked
// because it is the obvious attempt and it would have been a hole; recorded as
// a test so nobody has to check again.
func TestReopeningThroughProcDoesNotEscape(t *testing.T) {
	r := setup(t)

	f, err := os.Open(filepath.Join(r.View, "rules.md"))
	if err != nil {
		t.Fatalf("the view is not even readable: %v", err)
	}
	defer f.Close()

	again, err := os.OpenFile(filepath.Join("/proc/self/fd", itoa(int(f.Fd()))),
		os.O_RDWR, 0)
	if err == nil {
		_ = again.Close()
		t.Error("reopening through /proc/self/fd got write access to a read-only mount")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// Verify has to distinguish "never mounted" from "mounted and writable". They
// have different causes - a step not taken, against a step taken that did not
// work - and one error for both would hide the second behind the first.
func TestVerifyNamesWhichWayItIsBroken(t *testing.T) {
	needsRoot(t)

	src := filepath.Join(t.TempDir(), "ops")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	r := NewReadOnly(src)

	// Not mounted at all.
	if err := r.Verify(); !errors.Is(err, ErrNotMounted) {
		t.Errorf("an unmounted view gave %v, expected ErrNotMounted", err)
	}

	// Mounted, and writable: a plain bind, which is what you get if the
	// remount step is forgotten. This is the state Mount exists to prevent,
	// so Verify has to be able to name it.
	if err := os.MkdirAll(r.View, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := run("mount", "--bind", src, r.View); err != nil {
		t.Fatalf("bind: %v: %s", err, out)
	}
	defer func() { _, _ = run("umount", r.View) }()

	err := r.Verify()
	if !errors.Is(err, ErrWritable) {
		t.Fatalf("a writable bind gave %v, expected ErrWritable", err)
	}
	if errors.Is(err, ErrNotMounted) {
		t.Error("a writable mount was reported as not mounted")
	}

	// And the probe left nothing behind.
	if _, err := os.Stat(filepath.Join(src, ".pixelgo-ops-write-probe")); err == nil {
		t.Error("the write probe was left in the source directory")
	}
}

// Mount must be safe to run twice: a host where a previous run left the view
// in place is the common case, not an exception.
func TestMountTwiceIsTheSameAsOnce(t *testing.T) {
	r := setup(t)

	if err := r.Mount(); err != nil {
		t.Fatalf("the second mount failed: %v", err)
	}
	if err := r.Verify(); err != nil {
		t.Errorf("after mounting twice: %v", err)
	}
	// One mount, not two stacked: a stack would need two umounts, and the
	// second would be left behind by a cleanup that does one.
	if err := r.Unmount(); err != nil {
		t.Fatalf("unmount: %v", err)
	}
	if err := r.Verify(); !errors.Is(err, ErrNotMounted) {
		t.Error("a second mount was stacked under the first")
	}
	// Mounted again so the cleanup registered by setup has something to do.
	if err := r.Mount(); err != nil {
		t.Fatal(err)
	}
}

// A failed remount must not leave a writable bind behind. That state is worse
// than no mount at all, because it looks like a read-only share.
//
// The failure is forced by asking for a view that cannot be remounted - a
// path that the bind succeeds on and the remount does not is hard to arrange
// portably, so this checks the weaker thing the code promises: that Mount
// never returns an error while leaving the view mounted.
func TestMountLeavesNothingBehindWhenItFails(t *testing.T) {
	needsRoot(t)

	r := &ReadOnly{
		Source: t.TempDir(),
		View:   filepath.Join(t.TempDir(), "deep", "view"),
	}
	// A source that is a file, not a directory: refused before any mounting.
	bad := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(bad, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r2 := &ReadOnly{Source: bad, View: r.View}
	if err := r2.Mount(); err == nil {
		t.Fatal("a file was accepted as a source")
	}
	if r2.mounted() {
		t.Error("a failed Mount left the view mounted")
	}
}
