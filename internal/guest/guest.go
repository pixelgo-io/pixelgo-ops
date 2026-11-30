// Package guest holds what differs between one guest system and another.
//
// #6 chose Debian, and that was the right call. This package exists so that
// the choice is written in one declarative file rather than spread through the
// templates and the Go source, where the second guest would have been an `if`
// instead of a file.
//
// What it does NOT do, and this matters: a profile makes the *configuration*
// portable, not the *binary*. #6 also chose "built on the host, copied in as an
// ordinary dynamically linked binary", which works only while the host and the
// guest are the same distribution and release. A profile for Fedora would
// describe a guest we cannot put pixelgo into. A static binary is the price of
// a second guest; this package is only the part that is cheap.
//
// The other half of this is the image pin. The README says the base image is
// pinned by the SHA512SUMS Debian publishes. In practice the pin was a text
// file written by hand during the first boot, and nothing read it. An image
// that changes under you is an agent environment that changes under you, which
// is the one thing this repository exists to prevent - so the checksum lives in
// the profile, and Verify is what makes it more than a comment.
package guest

import (
	"bufio"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pixelgo-io/pixelgo-ops/profiles"
)

var (
	// ErrNoProfile is returned when the named profile does not exist.
	ErrNoProfile = errors.New("no such guest profile")

	// ErrChecksum is returned when an image does not match its profile.
	ErrChecksum = errors.New("image does not match the profile's checksum")

	// ErrNoChecksum is returned when the profile carries no checksum to
	// check against. Separate from ErrChecksum on purpose: "this image is
	// wrong" and "nobody said what right looks like" have different causes
	// and different fixes, and conflating them would let an unpinned profile
	// pass as verified.
	ErrNoChecksum = errors.New("the profile has no IMAGE_SHA512")
)

// Profile is one guest system, as declared in profiles/<name>.conf.
type Profile struct {
	// Name is the profile's own name, and the file's basename.
	Name string

	// ImageURL is where the base image is published.
	//
	// It must name a dated directory, not "latest". Debian moves "latest" on
	// every point release, so a checksum pinned against it fails a few weeks
	// later - and fails looking exactly like a tampered image, which is the
	// worst possible way to be wrong. Warn reports this.
	ImageURL string

	// ImageSHA512 is the published checksum of that image, lowercase hex.
	ImageSHA512 string

	// DefaultUser is the account cloud-init configures. Debian cloud images
	// use "debian", Ubuntu's use "ubuntu", Fedora's use "fedora". cloud-init
	// applies `password:` and `ssh_authorized_keys:` to whichever it is, so
	// getting this wrong produces a VM nobody can log into.
	DefaultUser string

	// Packages are installed on first boot, and for Debian trixie there are
	// none.
	//
	// Measured rather than assumed: the pinned genericcloud image already
	// carries curl and libcurl4t64 - cloud-init reported curl as "already the
	// newest version", so it was there before the request. With nothing to
	// install, first boot runs no apt-get update, downloads none of the 28.7 MB
	// it otherwise fetches, and needs no package domain in the allowlist. That
	// last part removes half of #7.
	//
	// It is a fact about the *pinned* image, not a general one, which is the
	// other reason the checksum belongs here.
	Packages []string

	// Libc is "glibc" or "musl". It decides whether a binary built on the
	// host can be copied in at all.
	Libc string
}

// Load reads a profile by name.
func Load(name string) (*Profile, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: %q", ErrNoProfile, name)
	}
	// No path separators: the name indexes an embedded file, and a profile
	// called "../../etc/passwd" should be a refusal rather than a read.
	if strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return nil, fmt.Errorf("%w: %q", ErrNoProfile, name)
	}

	b, err := profiles.FS.ReadFile(name + ".conf")
	if err != nil {
		return nil, fmt.Errorf("%w: %q (have: %s)", ErrNoProfile, name,
			strings.Join(Available(), ", "))
	}
	return parse(name, b)
}

// parse is Load without the embedded filesystem.
//
// Split out so the tests can hand it content. The alternative was shipping
// test profiles inside the binary, where they would be selectable by anybody
// who read the error message listing what is available.
func parse(name string, b []byte) (*Profile, error) {
	p := &Profile{Name: name}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			return nil, fmt.Errorf("profile %s: line %d: expected KEY=value, got %q",
				name, line, text)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		switch key {
		case "IMAGE_URL":
			p.ImageURL = value
		case "IMAGE_SHA512":
			p.ImageSHA512 = strings.ToLower(value)
		case "DEFAULT_USER":
			p.DefaultUser = value
		case "PACKAGES":
			p.Packages = splitList(value)
		case "LIBC":
			p.Libc = value
		default:
			// Refused rather than ignored. A profile with a misspelled key
			// would otherwise be silently incomplete, and the symptom would
			// arrive as a VM nobody can log into.
			return nil, fmt.Errorf("profile %s: line %d: unknown key %q",
				name, line, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("profile %s: %w", name, err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// splitList reads a comma-separated list, dropping empties. An empty value is
// an empty list, not a list holding one empty string.
func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (p *Profile) validate() error {
	if p.ImageURL == "" {
		return fmt.Errorf("profile %s: IMAGE_URL is empty", p.Name)
	}
	if p.DefaultUser == "" {
		return fmt.Errorf("profile %s: DEFAULT_USER is empty - cloud-init needs "+
			"a name to apply the account settings to", p.Name)
	}
	switch p.Libc {
	case "glibc", "musl":
	default:
		return fmt.Errorf("profile %s: LIBC is %q, expected \"glibc\" or \"musl\"",
			p.Name, p.Libc)
	}
	if p.ImageSHA512 != "" {
		if len(p.ImageSHA512) != 128 {
			return fmt.Errorf("profile %s: IMAGE_SHA512 is %d characters, expected 128",
				p.Name, len(p.ImageSHA512))
		}
		if _, err := hex.DecodeString(p.ImageSHA512); err != nil {
			return fmt.Errorf("profile %s: IMAGE_SHA512 is not hex", p.Name)
		}
	}
	// An empty checksum is allowed by validate and reported by Warn. It has to
	// be possible to add a profile before its checksum is known, or the first
	// step of adding one is a step you cannot take.
	return nil
}

// Available lists the profile names, sorted.
func Available() []string {
	var out []string
	_ = fs.WalkDir(profiles.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".conf") {
			out = append(out, strings.TrimSuffix(filepath.Base(path), ".conf"))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// Warn returns what is wrong with the profile but not wrong enough to refuse
// it, empty when there is nothing to say.
//
// Separate from validate because these are things a person should fix and not
// things that stop the tool working. A refusal here would mean a profile could
// not be added before its checksum was known.
func (p *Profile) Warn() []string {
	var out []string
	if p.ImageSHA512 == "" {
		out = append(out, fmt.Sprintf(
			"profile %s has no IMAGE_SHA512, so the image is not pinned: take it "+
				"from the SHA512SUMS published beside the image", p.Name))
	}
	if strings.Contains(p.ImageURL, "/latest/") {
		out = append(out, fmt.Sprintf(
			"profile %s points at a \"latest\" URL, which moves on every point "+
				"release: a pinned checksum will stop matching, and will look like "+
				"a tampered image rather than a moved one - use the dated directory",
			p.Name))
	}
	return out
}

// Verify checks an image file against the profile's checksum.
//
// It reads the whole file, which for a cloud image is a few hundred megabytes
// and about a second. That is the right trade for a command somebody runs
// before trusting the thing: a cheaper check that could be fooled would be
// worse than no check, because it would be believed.
func (p *Profile) Verify(imagePath string) error {
	if p.ImageSHA512 == "" {
		return fmt.Errorf("%w: cannot verify %s", ErrNoChecksum, imagePath)
	}
	f, err := os.Open(imagePath)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != p.ImageSHA512 {
		// Both values, in full. A truncated hash in an error message means
		// the person has to go and compute it again themselves to see what
		// happened.
		return fmt.Errorf("%w: %s\n  expected %s\n  got      %s",
			ErrChecksum, imagePath, p.ImageSHA512, got)
	}
	return nil
}
