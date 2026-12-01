// Package share serves a host directory to the guest, and decides who may
// write to it.
//
// The guest mounts what virtiofsd offers. A `ro` in the guest's /etc/fstab is
// the guest's own mount option, and the guest is the thing this repository
// exists not to trust - an agent that is root in the guest can run
// `mount -o remount,rw` and then write. Measured in a real VM, not reasoned:
// it rewrote the directory that holds the rules governing it, and it could
// have written into approved/, which is how it would approve its own requests.
//
// virtiofsd has no read-only option. The whole option list of 1.10.0 was
// checked: --cache, --sandbox, --writeback, --modcaps, and nothing for this.
//
// So the refusal goes underneath it. A read-only bind mount of the directory
// is what virtiofsd is pointed at, and it cannot open anything O_RDWR
// whatever the guest asks - the error comes from the host's kernel, where the
// guest has no reach. Verified in the same VM on the same day: the guest's
// remount still succeeds and the write that follows it does not.
//
// The host keeps write access through the original path. That is the point
// rather than a side effect: the host approves by writing to approved/, and
// the guest reads it through the read-only view. One directory, two mounts,
// opposite permissions.
//
// One thing checked and found not to be true, recorded so nobody defends
// against it: reopening a descriptor through /proc/self/fd does not bypass a
// mount's read-only flag. It returns EROFS as well.
package share

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrNotMounted is returned by Verify when the read-only view is absent.
//
// Its own error because it is the dangerous state: a VM whose shares were
// never made read-only looks identical from the inside, and every guarantee
// the design describes is then advisory.
var ErrNotMounted = errors.New("the read-only view is not mounted")

// ErrWritable is returned by Verify when the view exists and accepts writes.
//
// Distinct from ErrNotMounted because the causes differ: one is a step that
// was not taken, the other is a step that was taken and did not work.
var ErrWritable = errors.New("the read-only view accepts writes")

// ReadOnly is a read-only view of Source, served to the guest from View.
type ReadOnly struct {
	// Source is the directory the host writes to.
	Source string

	// View is where the read-only bind mount lives, and what virtiofsd is
	// given. Never the same path as Source: the whole mechanism is that one
	// path is writable and the other is not.
	View string
}

// NewReadOnly names the view beside the source, with a suffix.
//
// Beside rather than inside: a view mounted under its own source would appear
// in the guest's listing of it, and a recursive bind mount is a confusing
// thing to debug at the moment somebody is already confused.
func NewReadOnly(source string) *ReadOnly {
	return &ReadOnly{Source: source, View: strings.TrimRight(source, "/") + "-ro"}
}

// Mount makes the read-only view.
//
// Two steps, because Linux has no single call for this: bind the directory,
// then remount that bind read-only. A bind mount inherits the source's flags,
// so the first step alone produces a writable view - which is the mistake this
// function exists to make impossible to make by hand.
func (r *ReadOnly) Mount() error {
	if r.Source == r.View {
		return fmt.Errorf("source and view are the same path (%s): "+
			"one of them has to stay writable", r.Source)
	}
	fi, err := os.Stat(r.Source)
	if err != nil {
		return fmt.Errorf("source: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("source is not a directory: %s", r.Source)
	}
	if err := os.MkdirAll(r.View, 0o755); err != nil {
		return err
	}

	// Already mounted is success, not an error: Mount has to be safe to call
	// on a host where a previous run left the view in place, and the state
	// afterwards is the state that was asked for.
	if err := r.Verify(); err == nil {
		return nil
	}

	if out, err := run("mount", "--bind", r.Source, r.View); err != nil {
		return fmt.Errorf("bind %s -> %s: %v: %s", r.Source, r.View, err, out)
	}
	if out, err := run("mount", "-o", "remount,ro,bind", r.View); err != nil {
		// The bind succeeded and the remount did not, which leaves a WRITABLE
		// view in place. Taken away again rather than left: a half-made
		// read-only share is worse than none, because it looks like one.
		_, _ = run("umount", r.View)
		return fmt.Errorf("remount %s read-only: %v: %s - the writable bind was removed",
			r.View, err, out)
	}

	// Asked rather than assumed. The two commands can both report success on
	// a kernel or a filesystem that does not honour the flag, and this is the
	// one guarantee in the project it is worth paying a syscall to confirm.
	if err := r.Verify(); err != nil {
		_, _ = run("umount", r.View)
		return fmt.Errorf("%w - the mount was removed", err)
	}
	return nil
}

// Unmount takes the view away. A view that is not mounted is not an error.
func (r *ReadOnly) Unmount() error {
	if !r.mounted() {
		return nil
	}
	if out, err := run("umount", r.View); err != nil {
		return fmt.Errorf("umount %s: %v: %s", r.View, err, out)
	}
	return nil
}

// Verify reports whether the view exists and refuses writes.
//
// It tries to write. Reading the mount flags out of /proc would be cheaper and
// would answer a different question - what the kernel was asked for, rather
// than what it does. This is the guarantee the approval mechanism rests on, so
// it is worth one failed syscall to know rather than to believe.
func (r *ReadOnly) Verify() error {
	if !r.mounted() {
		return fmt.Errorf("%w: %s", ErrNotMounted, r.View)
	}
	probe := filepath.Join(r.View, ".pixelgo-ops-write-probe")
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		// It accepted the write. Removed through the SOURCE, because the view
		// is supposed to be read-only and removing it through the view would
		// only work in the case we are reporting as broken.
		_ = f.Close()
		_ = os.Remove(filepath.Join(r.Source, ".pixelgo-ops-write-probe"))
		return fmt.Errorf("%w: %s", ErrWritable, r.View)
	}
	if errors.Is(err, os.ErrPermission) || isReadOnlyFS(err) {
		return nil
	}
	// Something else entirely - a missing directory, a broken mount. Reported
	// as it came rather than folded into one of the two known answers.
	return fmt.Errorf("could not tell whether %s is read-only: %w", r.View, err)
}

// mounted reports whether View is a mount point.
//
// Compared by device and inode against its parent: a bind mount of a directory
// has the same contents as its source, so the only reliable local signal is
// that crossing into it crosses a mount boundary.
func (r *ReadOnly) mounted() bool {
	out, err := run("findmnt", "-n", "-o", "TARGET", "--mountpoint", r.View)
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) != ""
}

func isReadOnlyFS(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "read-only file system")
}

// run executes a mount-family tool, resolved rather than named: mount, umount
// and findmnt live in /usr/sbin on Debian, which is not on a non-root PATH.
func run(name string, args ...string) (string, error) {
	bin, err := lookTool(name)
	if err != nil {
		return "", err
	}
	out, err := exec.Command(bin, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// sbinDirs and lookTool repeat what internal/proxy learned the hard way: nft
// reported as "not installed" on a machine where it was installed, because
// Debian puts /usr/sbin on root's PATH and nobody else's, and check is the
// command people run before they have root.
//
// Duplicated rather than shared for now. A third copy is the point at which
// this belongs in its own package; two is not yet worth the import.
var sbinDirs = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}

func lookTool(name string) (string, error) {
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	for _, dir := range sbinDirs {
		candidate := filepath.Join(dir, name)
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() &&
			fi.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}
