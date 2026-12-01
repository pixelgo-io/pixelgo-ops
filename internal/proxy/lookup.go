package proxy

// Finding the tools, on a system where half of them are not on your PATH.
//
// Debian keeps administrative binaries in /usr/sbin and puts that directory on
// root's PATH and nobody else's. nft lives there. So exec.LookPath("nft")
// fails for an ordinary user on a machine where nftables is installed,
// readable and executable by everyone - and `check` then reported:
//
//	nft is not installed - install it with: sudo apt install nftables
//
// about a package that was already installed, sending the person to install it
// again. That is the worst shape an error message can have: confident, wrong,
// and actionable in the wrong direction.
//
// It is not an edge case either. Applying firewall rules needs root, so
// `check` is the command people run *before* they have it, as themselves. The
// common case was the broken one.
//
// The same applies to the tests, and more quietly: a test that calls LookPath
// to decide whether to skip does not fail when the tool is unreachable - it
// skips, reports ok, and the thing it was guarding goes unchecked. The proxy
// and firewall tests are exactly the ones that must not do that.

import (
	"os"
	"os/exec"
	"path/filepath"
)

// sbinDirs are the directories a non-root PATH leaves out.
//
// In the order a PATH would have them: local before distribution. On a
// usrmerge system /sbin is a symlink to /usr/sbin and the second lookup is
// harmless; on one without it, it is the only one that finds anything.
var sbinDirs = []string{
	"/usr/local/sbin", "/usr/sbin", "/sbin",

	// And where helper daemons live, which is a different kind of "not on
	// PATH": virtiofsd is installed as /usr/libexec/virtiofsd on Debian and
	// under /usr/lib/qemu elsewhere, and it is on nobody's PATH, root
	// included. A tool that is never typed by a person still has to be found
	// by one that is.
	"/usr/libexec", "/usr/lib/qemu", "/usr/lib/virtiofsd",
}

// LookTool returns the full path to an executable, searching PATH and then the
// sbin directories.
//
// Exported because internal/ops needs it for virtiofsd, which Debian installs
// as /usr/libexec/virtiofsd - not on anyone's PATH, root included.
//
// The full path rather than the name, so callers can exec what was found.
// Looking the tool up in one place and running it by name in another is how
// you get a check that passes and a command that fails.
func LookTool(name string) (string, error) {
	return lookTool(name)
}

func lookTool(name string) (string, error) {
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	for _, dir := range sbinDirs {
		candidate := filepath.Join(dir, name)
		fi, err := os.Stat(candidate)
		if err != nil || fi.IsDir() {
			continue
		}
		// Executable by somebody. Not necessarily by us: a tool that needs
		// root to run is still present, and reporting it as missing would be
		// the same mistake in a different place. Whether we may run it is a
		// separate question, and Available asks it separately.
		if fi.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	// Reported as LookPath would, so callers can keep treating it as one
	// failure with one meaning.
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}
