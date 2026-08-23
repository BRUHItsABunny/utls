// Package godebug is a minimal stand-in for the standard library's
// internal/godebug, which cannot be imported from outside std.
//
// It supports the subset of the API that crypto/tls uses: reading a setting's
// current value from the GODEBUG environment variable, and counting non-default
// uses (which upstream reports through runtime/metrics; here it is a no-op).
//
// Unlike the standard library's version, values are read from the environment
// on every call rather than cached at startup, so a test that changes GODEBUG
// takes effect immediately.
package godebug

import (
	"os"
	"strings"
	"sync/atomic"
)

// A Setting is a single GODEBUG setting.
type Setting struct {
	name     string
	nonDefau atomic.Uint64
}

// New returns the Setting for the GODEBUG variable of the given name.
func New(name string) *Setting {
	return &Setting{name: name}
}

// Name returns the name of the setting.
func (s *Setting) Name() string { return s.name }

// String returns a printable form of the setting.
func (s *Setting) String() string { return s.name + "=" + s.Value() }

// IncNonDefault increments the non-default behaviour counter. The standard
// library exposes this through runtime/metrics; uTLS only counts it.
func (s *Setting) IncNonDefault() { s.nonDefau.Add(1) }

// Value returns the current value of the setting, or "" if it is unset.
//
// Later settings in GODEBUG override earlier ones, matching the standard
// library's behaviour.
func (s *Setting) Value() string {
	value := ""
	for field := range strings.SplitSeq(os.Getenv("GODEBUG"), ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(field), "=")
		if ok && key == s.name {
			value = val
		}
	}
	return value
}
