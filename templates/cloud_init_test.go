package templates

// Nothing renders cloud-init.yaml yet - `up` is not written. So without this
// file the template is text nobody has executed, and the first time anybody
// finds out whether it parses is during a boot, which is the most expensive
// place to find out.
//
// What these tests check, in order of how much they are worth:
//
//  1. It renders at all, with missingkey=error, so a field renamed in the Go
//     struct breaks a test rather than producing "<no value>" in a file a VM
//     then boots.
//  2. The output is valid YAML, checked by a real parser.
//  3. The decisions that were measured stay in it: no distribution name, no
//     apt request when there is nothing to install, and the proxy in the
//     unit's drop-in and not only in /etc/environment.

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"text/template"
)

// The data cloud-init.yaml expects. Declared here rather than imported,
// because the package that will pass it does not exist yet - and when it does,
// this struct is the specification it has to satisfy.
type mount struct {
	Tag       string
	GuestPath string
	ReadOnly  bool
}

type cloudInitData struct {
	Name     string
	ProxyURL string
	Mounts   []mount
	Packages []string
}

func render(t *testing.T, d cloudInitData) string {
	t.Helper()
	raw, err := FS.ReadFile("cloud-init.yaml")
	if err != nil {
		t.Fatalf("the template is not embedded: %v", err)
	}
	// missingkey=error for the same reason proxy.go uses it: a field that
	// disappears should stop the build's tests, not quietly render as nothing.
	tpl, err := template.New("cloud-init.yaml").Option("missingkey=error").Parse(string(raw))
	if err != nil {
		t.Fatalf("the template does not parse: %v", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, d); err != nil {
		t.Fatalf("the template does not render: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "<no value>") {
		t.Errorf("the rendered output contains <no value>:\n%s", out)
	}
	if strings.Contains(out, "{{") {
		t.Errorf("the rendered output still contains a template action:\n%s", out)
	}
	return out
}

func sample() cloudInitData {
	return cloudInitData{
		Name:     "pixelgo-vm",
		ProxyURL: "http://192.168.122.1:8888",
		Mounts: []mount{
			{Tag: "ops", GuestPath: "/mnt/ops", ReadOnly: true},
			{Tag: "workspace", GuestPath: "/workspace", ReadOnly: false},
		},
	}
}

// The case that actually ships: the pinned Debian image needs nothing
// installed, so first boot must make no apt request at all. That is what keeps
// the guest from needing a package domain in the allowlist.
func TestCloudInitMakesNoAptRequestWithNoPackages(t *testing.T) {
	out := render(t, sample())

	if !strings.Contains(out, "package_update: false") {
		t.Error("package_update is not false with an empty package list")
	}
	if strings.Contains(out, "packages:") {
		t.Errorf("a packages: block was emitted for an empty list:\n%s", out)
	}
}

func TestCloudInitInstallsWhatTheProfileNames(t *testing.T) {
	d := sample()
	d.Packages = []string{"libcurl4t64", "ca-certificates"}

	out := render(t, d)

	if !strings.Contains(out, "package_update: true") {
		t.Error("package_update is not true when there are packages")
	}
	for _, p := range d.Packages {
		if !strings.Contains(out, "- "+p) {
			t.Errorf("%q is not in the rendered packages:\n%s", p, out)
		}
	}
}

// The template must name no distribution and no package of its own. The whole
// point of the guest profile is that the second guest is a file, and a package
// name written here undoes that quietly.
func TestCloudInitNamesNoDistribution(t *testing.T) {
	out := strings.ToLower(render(t, sample()))

	for _, word := range []string{
		"debian", "ubuntu", "fedora", "alpine", "trixie", "bookworm",
		"apt-get", "dnf", "apk",
		"libcurl", "build-essential",
	} {
		// Allowed inside a comment: the comments explain why things are the
		// way they are, and that explanation names the measurement. Only the
		// YAML must be neutral.
		for _, line := range strings.Split(out, "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			if strings.Contains(s, word) {
				t.Errorf("the template names %q outside a comment: %q", word, s)
			}
		}
	}
}

// The measured finding: /etc/environment is read by PAM for login sessions and
// not by systemd for services. The proxy has to reach the unit, and the unit
// is what the agent runs as.
func TestCloudInitPutsTheProxyWhereTheServiceReadsIt(t *testing.T) {
	out := render(t, sample())

	if !strings.Contains(out, "pixelgo.service.d") {
		t.Error("no systemd drop-in: the service will not see the proxy")
	}
	if !strings.Contains(out, "Environment=http_proxy=") {
		t.Error("the drop-in does not set http_proxy in the unit's environment")
	}
	// And the login copy stays. Someone who types curl by hand should go the
	// same way the agent does.
	if !strings.Contains(out, "/etc/environment") {
		t.Error("the login-session copy was dropped")
	}
}

// mount -a fails silently on a tag the domain XML does not export, and this
// has never been observed working - the first boot used plain qemu with no
// virtiofs. The least the template can do is record what happened.
func TestCloudInitRecordsWhetherTheMountsWorked(t *testing.T) {
	out := render(t, sample())

	if !strings.Contains(out, "px-mount.log") {
		t.Error("the result of mount -a is not recorded anywhere")
	}
	for _, m := range sample().Mounts {
		if !strings.Contains(out, m.Tag) || !strings.Contains(out, m.GuestPath) {
			t.Errorf("mount %s -> %s is missing from fstab", m.Tag, m.GuestPath)
		}
	}
	if !strings.Contains(out, "virtiofs  ro,defaults") {
		t.Error("the read-only mount is not mounted read-only")
	}
}

// The agent must not start without rules. The same condition `check` enforces
// on the host: an agent with no written rules has nothing to obey.
func TestCloudInitDoesNotStartTheAgentWithoutRules(t *testing.T) {
	out := render(t, sample())

	if !strings.Contains(out, "systemctl enable --now pixelgo.service") {
		t.Error("the agent is never started")
	}
	if !strings.Contains(out, "/mnt/ops/rules") {
		t.Error("the start is not conditional on rules/")
	}
}

// An absent unit must not fail the boot.
//
// The regression test for an observed failure, not an imagined one:
// `systemctl enable` on a unit that does not exist returns non-zero, and
// cloud-init takes that as a failure of the whole scripts-user module. Every
// boot then reports as degraded, and `cloud-init status` - which up wants as
// its health signal - says nothing, because it always says the same thing.
//
// pixelgo.service does not exist yet. Until it does, this is every boot.
func TestCloudInitToleratesAMissingUnit(t *testing.T) {
	out := render(t, sample())

	if !strings.Contains(out, "systemctl cat pixelgo.service") {
		t.Error("the start does not check whether the unit exists first, so an " +
			"absent unit fails the boot")
	}
	// And the absence has to be recorded. A guard that silently does nothing
	// leaves somebody wondering why the agent is not running.
	if !strings.Contains(out, "not installed yet") {
		t.Error("an absent unit is not recorded anywhere")
	}
	// A unit that exists and fails must still fail: `|| true` anywhere on that
	// line would make a broken install look like a clean boot.
	if strings.Contains(out, "systemctl enable --now pixelgo.service || true") ||
		strings.Contains(out, "systemctl enable --now pixelgo.service 2>/dev/null || echo") {
		t.Error("a failing start is swallowed, so a broken install reports a clean boot")
	}
}

// Valid YAML, according to something that is not us.
//
// cloud-init is stricter than a YAML parser, so passing this does not mean
// cloud-init will accept it - but failing it means cloud-init certainly will
// not, and that is worth catching here rather than during a boot.
//
// Shelled out to python because this module has no dependencies and a YAML
// library is not worth acquiring for one assertion. Skipped where python or
// pyyaml is absent, the same way the proxy tests skip without tinyproxy.
func TestCloudInitRendersValidYAML(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	if err := exec.Command(py, "-c", "import yaml").Run(); err != nil {
		t.Skip("pyyaml is not installed")
	}

	for _, tc := range []struct {
		name string
		data cloudInitData
	}{
		{"no packages", sample()},
		{"with packages", func() cloudInitData {
			d := sample()
			d.Packages = []string{"libcurl4t64"}
			return d
		}()},
		{"no mounts", func() cloudInitData {
			d := sample()
			d.Mounts = nil
			return d
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := render(t, tc.data)

			cmd := exec.Command(py, "-I", "-c",
				"import sys,yaml; yaml.safe_load(sys.stdin.read())")
			cmd.Stdin = strings.NewReader(out)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("the rendered template is not valid YAML: %v\n%s\n--- rendered ---\n%s",
					err, b, out)
			}
		})
	}
}
