package guest

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The profile that ships has to load, or nothing downstream of it works. This
// is the equivalent of the config test that asserts the defaults are usable:
// a shipped profile that does not parse is a release nobody can run.
func TestTheShippedProfileLoads(t *testing.T) {
	p, err := Load("debian-trixie")
	if err != nil {
		t.Fatalf("the shipped profile does not load: %v", err)
	}
	if p.DefaultUser != "debian" {
		t.Errorf("DefaultUser is %q, expected debian", p.DefaultUser)
	}
	if p.Libc != "glibc" {
		t.Errorf("Libc is %q, expected glibc", p.Libc)
	}
	if len(p.Packages) != 0 {
		t.Errorf("Packages is %v, expected empty - the pinned image already "+
			"carries curl and libcurl", p.Packages)
	}
	if !strings.HasSuffix(p.ImageURL, ".qcow2") {
		t.Errorf("ImageURL does not name a qcow2: %q", p.ImageURL)
	}
}

func TestAvailableListsTheShippedProfile(t *testing.T) {
	got := Available()
	if len(got) == 0 {
		t.Fatal("no profiles are embedded at all")
	}
	found := false
	for _, n := range got {
		if n == "debian-trixie" {
			found = true
		}
	}
	if !found {
		t.Errorf("debian-trixie is not listed: %v", got)
	}
}

// An unknown name must say what does exist. A refusal that does not is a
// refusal somebody answers by guessing.
func TestAnUnknownProfileNamesWhatExists(t *testing.T) {
	_, err := Load("debian-bookworm")
	if !errors.Is(err, ErrNoProfile) {
		t.Fatalf("expected ErrNoProfile, got %v", err)
	}
	if !strings.Contains(err.Error(), "debian-trixie") {
		t.Errorf("the error does not list what is available: %v", err)
	}
}

// The name indexes a file, so it must not be able to leave the set.
func TestAProfileNameCannotBeAPath(t *testing.T) {
	for _, name := range []string{
		"../../etc/passwd", "..", ".", "sub/dir", `back\slash`, "",
	} {
		if _, err := Load(name); !errors.Is(err, ErrNoProfile) {
			t.Errorf("Load(%q) was not refused: %v", name, err)
		}
	}
}

// --- the parser -------------------------------------------------------------

const minimal = "IMAGE_URL=https://example.invalid/i.qcow2\n" +
	"DEFAULT_USER=someone\n" +
	"LIBC=glibc\n"

func TestAnUnknownKeyIsRefused(t *testing.T) {
	_, err := parse("t", []byte(minimal+"DEFULT_USER=typo\n"))
	if err == nil {
		t.Fatal("a misspelled key was accepted")
	}
	if !strings.Contains(err.Error(), "DEFULT_USER") {
		t.Errorf("the error does not name the key: %v", err)
	}
	// Ignoring it instead would leave the profile silently incomplete, and the
	// symptom arrives as a VM nobody can log into.
}

func TestTheRequiredFieldsAreRequired(t *testing.T) {
	cases := map[string]string{
		"no url":  "DEFAULT_USER=someone\nLIBC=glibc\n",
		"no user": "IMAGE_URL=https://example.invalid/i.qcow2\nLIBC=glibc\n",
		"bad libc": "IMAGE_URL=https://example.invalid/i.qcow2\n" +
			"DEFAULT_USER=someone\nLIBC=uclibc\n",
	}
	for name, body := range cases {
		if _, err := parse("t", []byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPackagesParseAsAList(t *testing.T) {
	p, err := parse("t", []byte(minimal+"PACKAGES=a, b ,,c\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "b", "c"}
	if len(p.Packages) != len(want) {
		t.Fatalf("got %v, want %v", p.Packages, want)
	}
	for i := range want {
		if p.Packages[i] != want[i] {
			t.Errorf("got %v, want %v", p.Packages, want)
		}
	}

	// And an empty value is an empty list, not a list holding "".
	p, err = parse("t", []byte(minimal+"PACKAGES=\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Packages) != 0 {
		t.Errorf("an empty PACKAGES produced %v", p.Packages)
	}
}

func TestAMalformedChecksumIsRefused(t *testing.T) {
	for _, bad := range []string{
		"abc",
		strings.Repeat("g", 128), // right length, not hex
		strings.Repeat("a", 127),
	} {
		if _, err := parse("t", []byte(minimal+"IMAGE_SHA512="+bad+"\n")); err == nil {
			t.Errorf("IMAGE_SHA512=%.10s... was accepted", bad)
		}
	}
	// Uppercase is accepted and normalised: the published sums are lowercase,
	// but somebody pasting from a terminal should not be told they are wrong.
	p, err := parse("t", []byte(minimal+"IMAGE_SHA512="+strings.Repeat("A", 128)+"\n"))
	if err != nil {
		t.Fatalf("uppercase hex was refused: %v", err)
	}
	if p.ImageSHA512 != strings.Repeat("a", 128) {
		t.Error("the checksum was not lowercased")
	}
}

// --- the warnings -----------------------------------------------------------

// An empty checksum must load and warn, not fail. If it failed, the first step
// of adding a profile would be a step you cannot take: you need the profile in
// order to know which image to download in order to get its checksum.
func TestAnUnpinnedProfileLoadsAndWarns(t *testing.T) {
	p, err := parse("t", []byte(minimal))
	if err != nil {
		t.Fatalf("a profile without a checksum was refused: %v", err)
	}
	w := p.Warn()
	if len(w) == 0 {
		t.Fatal("an unpinned profile produced no warning")
	}
	if !strings.Contains(strings.Join(w, " "), "IMAGE_SHA512") {
		t.Errorf("the warning does not name the missing field: %v", w)
	}
}

// A "latest" URL cannot be pinned: Debian moves it on every point release, so
// a checksum against it stops matching and looks like a tampered image.
func TestALatestURLWarns(t *testing.T) {
	body := "IMAGE_URL=https://cloud.debian.org/images/cloud/trixie/latest/i.qcow2\n" +
		"DEFAULT_USER=someone\nLIBC=glibc\nIMAGE_SHA512=" + strings.Repeat("a", 128) + "\n"
	p, err := parse("t", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p.Warn(), " ")
	if !strings.Contains(joined, "latest") {
		t.Errorf("a /latest/ URL produced no warning: %v", p.Warn())
	}

	// And a dated URL does not warn, or the warning would be noise.
	body = strings.Replace(body, "/latest/", "/20261120-1234/", 1)
	p, err = parse("t", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warn()) != 0 {
		t.Errorf("a dated, pinned profile warned anyway: %v", p.Warn())
	}
}

// --- verification -----------------------------------------------------------

func writeImage(t *testing.T, content string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "image.qcow2")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512([]byte(content))
	return path, hex.EncodeToString(h[:])
}

func TestVerifyAcceptsTheRightImage(t *testing.T) {
	path, sum := writeImage(t, "pretend this is a cloud image")
	p, err := parse("t", []byte(minimal+"IMAGE_SHA512="+sum+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(path); err != nil {
		t.Errorf("the correct image was rejected: %v", err)
	}
}

// The case the whole mechanism exists for. An image that changes under you is
// an agent environment that changes under you.
func TestVerifyRefusesAChangedImage(t *testing.T) {
	path, sum := writeImage(t, "the image we pinned")
	p, err := parse("t", []byte(minimal+"IMAGE_SHA512="+sum+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("something else entirely"), 0o644); err != nil {
		t.Fatal(err)
	}

	err = p.Verify(path)
	if !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum, got %v", err)
	}
	// Both hashes in full, or the person has to go and compute one themselves
	// to find out what happened.
	if !strings.Contains(err.Error(), sum) {
		t.Errorf("the error does not carry the expected hash: %v", err)
	}
	if strings.Count(err.Error(), "expected") != 1 || !strings.Contains(err.Error(), "got") {
		t.Errorf("the error does not show both values: %v", err)
	}
}

// "This image is wrong" and "nobody said what right looks like" are different
// problems. Returning the same error for both would let an unpinned profile
// pass as verified.
func TestVerifyWithoutAChecksumIsItsOwnError(t *testing.T) {
	path, _ := writeImage(t, "anything")
	p, err := parse("t", []byte(minimal))
	if err != nil {
		t.Fatal(err)
	}

	err = p.Verify(path)
	if !errors.Is(err, ErrNoChecksum) {
		t.Fatalf("expected ErrNoChecksum, got %v", err)
	}
	if errors.Is(err, ErrChecksum) {
		t.Error("an unpinned profile reported a checksum mismatch")
	}
}

func TestVerifyReportsAMissingImage(t *testing.T) {
	p, err := parse("t", []byte(minimal+"IMAGE_SHA512="+strings.Repeat("a", 128)+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(filepath.Join(t.TempDir(), "absent.qcow2")); err == nil {
		t.Error("a missing image verified")
	} else if errors.Is(err, ErrChecksum) {
		t.Errorf("a missing file was reported as a mismatch: %v", err)
	}
}
