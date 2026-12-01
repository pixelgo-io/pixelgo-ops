package ops

// The checks behind "pixelgo-ops check".
//
// They live here rather than in cli/ for one reason: they are the part worth
// testing, and a function that prints as it goes cannot be tested without
// capturing output. RunChecks decides, cmdCheck prints.
//
// Nothing here modifies anything. "check" is the command a person runs when
// something is already wrong, and a diagnostic that changes state is one you
// cannot run twice to see whether the change helped.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pixelgo-io/pixelgo-ops/internal/config"
	"github.com/pixelgo-io/pixelgo-ops/internal/guest"
	"github.com/pixelgo-io/pixelgo-ops/internal/proxy"
	"github.com/pixelgo-io/pixelgo-ops/internal/share"
)

// Result is one line of the report.
//
// Pending is separate from OK=false on purpose. "libvirt is missing" is the
// person's problem and they can fix it; "this check is not written yet" is
// ours, and presenting the two the same way would either send someone looking
// for a fault that is not theirs, or hide the fact that the list is short.
type Result struct {
	Name    string // what was checked, in the present tense
	OK      bool
	Pending bool   // not implementable yet - neither pass nor fail
	Remedy  string // what to do about it; empty when OK

	// External marks a check about the machine rather than about the
	// installation: whether tinyproxy is there, whether nftables is there.
	//
	// The distinction is not cosmetic. "The structure is complete" and "this
	// machine can run it" are different questions with different remedies, and
	// conflating them means a correctly installed pixelgo-ops reports itself
	// broken on a machine that is merely missing a package. It also keeps the
	// tests honest: a test asserting a complete structure passes must not
	// depend on what happens to be installed where it runs.
	External bool
}

// Failed reports whether this result should make "check" exit non-zero.
func (r Result) Failed() bool { return !r.OK && !r.Pending }

// RunChecks verifies the environment and returns one Result per check, in a
// fixed order: the structure first, then the configuration, then what the
// structure is for, then the external tools. That order is also the order in
// which things go wrong - a missing directory makes every later check
// meaningless - so reading the report from the top gives the first real cause
// rather than the loudest symptom.
func RunChecks(opsDir string) []Result {
	var out []Result

	// 1. The structure.
	//
	// dirOK gates everything after it, and nothing else does. Only a missing
	// opsDir makes the later checks meaningless; a missing subdirectory does
	// not - the config file is still readable and still worth validating. The
	// first version of this gated on the subdirectories too, and the result was
	// a report that hid a broken config behind one absent directory, which is
	// the opposite of what someone running "check" after an install needs.
	dirOK := true

	fi, err := os.Stat(opsDir)
	switch {
	case err != nil:
		dirOK = false
		out = append(out, Result{
			Name:   fmt.Sprintf("%s exists", opsDir),
			Remedy: fmt.Sprintf("run: pixelgo-ops init --dir %s", opsDir),
		})
	case !fi.IsDir():
		dirOK = false
		out = append(out, Result{
			Name:   fmt.Sprintf("%s exists", opsDir),
			Remedy: "it exists but is not a directory",
		})
	default:
		out = append(out, Result{Name: fmt.Sprintf("%s exists", opsDir), OK: true})
	}

	// Every directory init creates. Reported as one line rather than seven:
	// if several are missing the cause is the same, and the remedy is the same.
	if dirOK {
		var missing []string
		for _, d := range AllDirs() {
			if fi, err := os.Stat(filepath.Join(opsDir, d)); err != nil || !fi.IsDir() {
				missing = append(missing, d+"/")
			}
		}
		if len(missing) > 0 {
			out = append(out, Result{
				Name:   "all directories are present",
				Remedy: fmt.Sprintf("missing: %v - run: pixelgo-ops init --dir %s", missing, opsDir),
			})
		} else {
			out = append(out, Result{Name: "all directories are present", OK: true})
		}
	}

	// 2. The configuration.
	if dirOK {
		cfg, err := config.Load(opsDir)
		if err != nil {
			out = append(out, Result{
				Name:   "config loads",
				Remedy: err.Error(),
			})
		} else {
			out = append(out, Result{Name: "config loads", OK: true})

			if err := cfg.Validate(); err != nil {
				out = append(out, Result{
					Name:   "config is valid",
					Remedy: err.Error(),
				})
			} else {
				out = append(out, Result{Name: "config is valid", OK: true})
			}
		}

		// The allowlist is a file, not a directory, so the loop above misses it.
		// An absent one is not the same as an empty one: empty is the documented
		// starting state, absent means init never finished.
		//
		// The path is built from opsDir rather than from cfg, because cfg is nil
		// when the config failed to load and this check still has an answer.
		if _, err := os.Stat(filepath.Join(opsDir, config.FileAllowlist)); err != nil {
			out = append(out, Result{
				Name: "the allowlist file exists",
				Remedy: fmt.Sprintf("%s is missing - run: pixelgo-ops init --dir %s",
					config.FileAllowlist, opsDir),
			})
		} else {
			out = append(out, Result{Name: "the allowlist file exists", OK: true})
		}
	}

	// 3. What the structure is for.
	//
	// This is the check that stops "up", and the only one whose remedy is work
	// rather than a command: an agent with no written rules has nothing to
	// follow, and nothing the tool does afterwards can substitute for it.
	if dirOK {
		empty, err := RulesEmpty(opsDir)
		switch {
		case err != nil:
			out = append(out, Result{Name: "rules/ is not empty", Remedy: err.Error()})
		case empty:
			out = append(out, Result{
				Name: "rules/ is not empty",
				Remedy: fmt.Sprintf("write the document that governs the agent into %s - see docs/root-task.md",
					filepath.Join(opsDir, config.DirRules)),
			})
		default:
			out = append(out, Result{Name: "rules/ is not empty", OK: true})
		}
	}

	// 3b. The guest.
	//
	// Between the configuration and the external tools, because that is the
	// order in which it fails: a profile that does not load makes the image
	// question meaningless, and a missing image makes the hypervisor question
	// academic.
	if dirOK {
		if cfg, err := config.Load(opsDir); err == nil {
			prof, err := guest.Load(cfg.Guest)
			if err != nil {
				out = append(out, Result{
					Name:   "the guest profile loads",
					Remedy: err.Error(),
				})
			} else {
				out = append(out, Result{
					Name: fmt.Sprintf("the guest profile %q loads", prof.Name),
					OK:   true,
				})

				// Warnings are their own lines rather than a note on the one
				// above. An unpinned image is not a broken installation and
				// must not fail the command - but it is also not something to
				// print quietly beside a tick.
				for _, w := range prof.Warn() {
					out = append(out, Result{
						Name:    "the base image is pinned",
						Pending: true,
						Remedy:  w,
					})
				}

				// And the image itself. Three outcomes, not two: absent,
				// present and unverifiable, present and wrong. A person who
				// has not downloaded it yet needs a different sentence from a
				// person whose image does not match.
				img := cfg.ImagePath()
				switch _, statErr := os.Stat(img); {
				case statErr != nil:
					out = append(out, Result{
						Name: "the base image is present",
						Remedy: fmt.Sprintf("%s is missing - download it from %s "+
							"and verify it against the published SHA512SUMS",
							img, prof.ImageURL),
						// About the machine, not the installation: the image is
						// a downloaded artefact, not something init creates.
						// Same category as "is tinyproxy installed".
						External: true,
					})
				default:
					if err := prof.Verify(img); err != nil {
						if errors.Is(err, guest.ErrNoChecksum) {
							out = append(out, Result{
								Name:    "the base image matches the profile",
								Pending: true,
								Remedy: "not checked: the profile carries no " +
									"IMAGE_SHA512, so there is nothing to check against",
								External: true,
							})
						} else {
							out = append(out, Result{
								Name:     "the base image matches the profile",
								Remedy:   err.Error(),
								External: true,
							})
						}
					} else {
						out = append(out, Result{
							Name: "the base image matches the profile", OK: true,
							External: true,
						})
					}
				}
			}
		}
	}

	// 3c. The read-only view.
	//
	// Absent is normal before "up": nothing has mounted it yet. Present and
	// writable is not normal, and it is the dangerous state - a VM whose
	// shares were never made read-only looks identical from the inside, and
	// every guarantee the design describes is then the guest's own promise.
	if dirOK {
		ro := share.NewReadOnly(opsDir)
		switch err := ro.Verify(); {
		case err == nil:
			out = append(out, Result{
				Name: "the read-only view refuses writes", OK: true,
			})
		case errors.Is(err, share.ErrNotMounted):
			out = append(out, Result{
				Name:    "the read-only view is mounted",
				Pending: true,
				Remedy: fmt.Sprintf("not mounted yet - up creates %s, and until "+
					"it does, a guest would get a share it can remount writable",
					ro.View),
			})
		default:
			// Including ErrWritable. Reported as a failure, because this is
			// the one case where everything looks configured and nothing is
			// enforced.
			out = append(out, Result{
				Name:   "the read-only view refuses writes",
				Remedy: err.Error(),
			})
		}
	}

	// 4. The external tools.
	//
	// Not called, because they are not written: hypervisor.Detect and
	// Proxy.Available both panic. Listing them as pending keeps the report
	// honest - the alternative is a report that passes cleanly on a machine
	// where nothing could actually start.
	out = append(out, Result{
		Name:     "the hypervisor is usable",
		Pending:  true,
		Remedy:   "not implemented yet - the KVM and Hyper-V backends are skeletons",
		External: true,
	})

	// The proxy check is no longer pending, so it reports for real. It needs
	// the configuration to know which proxy is wanted, which is why it sits
	// after the config checks rather than with the hypervisor.
	if dirOK {
		if cfg, err := config.Load(opsDir); err == nil {
			p := proxy.New(cfg.OpsDir, cfg.ProxyKind, cfg.ProxyPort, cfg.TrafficLogPath())
			if err := p.Available(); err != nil {
				out = append(out, Result{
					Name:     "the proxy is installed",
					Remedy:   err.Error(),
					External: true,
				})
			} else {
				out = append(out, Result{
					Name:     fmt.Sprintf("%s is installed", cfg.ProxyKind),
					OK:       true,
					External: true,
				})

				// Installed is not the same as able to start.
				//
				// On Ubuntu the package ships an apparmor profile that
				// permits a configuration only under its own directory,
				// while we generate ours in the ops directory. The proxy
				// then starts, is refused the file by the kernel, and
				// reports that it could not open a file that is plainly
				// there - so a person who ran "check" and saw a green line
				// has been told the opposite of what happens next.
				//
				// Reported, not failed. Whether the profile would actually
				// stop us needs its mode, and that file is root-only, while
				// check is meant to be safe to run as anyone. Refusing on a
				// guess would break installations that are fine.
				if c := p.Confinement(); c.Suspect() {
					out = append(out, Result{
						Name:    "the proxy can read a generated configuration",
						Pending: true,
						Remedy: fmt.Sprintf(
							"%s exists, so %s may be refused a configuration outside it.\n"+
								"      Not checked: that needs the profile's mode, which only root can read.\n"+
								"      %s",
							c.ProfilePath, cfg.ProxyKind,
							proxy.IndentLines(c.Remedy(filepath.Dir(p.ConfigPath)), "      ")),
						External: true,
					})
				}
			}

			// virtiofsd, which is what serves the shares at all. Without it
			// the ops directory is not in the guest, the binary is not
			// installed and the agent has nothing to read - so it is not a
			// lesser dependency than the proxy. Not on PATH either: Debian
			// installs it as /usr/libexec/virtiofsd.
			if path, err := proxy.LookTool("virtiofsd"); err != nil {
				out = append(out, Result{
					Name: "virtiofsd is installed",
					Remedy: "virtiofsd is not installed - install it with: " +
						"sudo apt install virtiofsd   (or the equivalent for your " +
						"system). Without it the guest gets no shares at all.",
					External: true,
				})
			} else {
				out = append(out, Result{
					Name:     fmt.Sprintf("virtiofsd is installed (%s)", path),
					OK:       true,
					External: true,
				})
			}

			// The firewall is what makes the proxy mandatory rather than
			// advisory, so a missing nft is not a lesser problem than a
			// missing proxy. Reported separately because the remedy differs.
			//
			// Only whether the tool is there. Whether rules are loaded is a
			// question about a running system, and "check" is for before one
			// is running.
			fw := proxy.NewFirewall("192.168.122.0/24", cfg.ProxyPort)
			if err := fw.Available(); err != nil {
				if errors.Is(err, proxy.ErrNoNftables) {
					out = append(out, Result{
						Name:     "nftables is installed",
						Remedy:   err.Error(),
						External: true,
					})
				} else {
					// Not root. True, and not a fault of the installation:
					// check is meant to be safe to run as anyone.
					out = append(out, Result{
						Name:     "firewall rules can be applied",
						Pending:  true,
						Remedy:   "not checked - up needs root for this, check does not",
						External: true,
					})
				}
			} else {
				out = append(out, Result{
					Name: "nftables is installed", OK: true, External: true,
				})
			}
		}
	}

	return out
}
