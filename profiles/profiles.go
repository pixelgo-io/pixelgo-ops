// Package profiles holds one declarative file per supported guest system,
// embedded into the binary.
//
// Embedded for the same reason templates/ is: `make install` copies the binary
// and nothing else, so a profile read relative to the working directory would
// work only from a checkout.
//
// Adding a guest is adding a file here. That is the whole point of the package
// existing - see internal/guest for what the fields mean, and for why a
// profile is necessary but not sufficient for a second guest.
package profiles

import "embed"

//go:embed *.conf
var FS embed.FS
