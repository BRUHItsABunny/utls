package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"os"
	"testing"
)

// countingSource is a deterministic, non-repeating entropy source. A constant
// source would not detect a key derived from a different offset in the stream.
type countingSource struct{ n byte }

func (s *countingSource) Read(b []byte) (int, error) {
	for i := range b {
		s.n++
		b[i] = s.n
	}
	return len(b), nil
}

// TestConfigRandDrivesKeyGeneration is a regression test for the Go 1.27
// change that made the crypto packages ignore a caller-supplied io.Reader
// (crypto/internal/rand.CustomReader) unless GODEBUG=cryptocustomrand=1.
// uTLS restores Config.Rand for key generation without that GODEBUG, so this
// test explicitly clears it.
func TestConfigRandDrivesKeyGeneration(t *testing.T) {
	t.Setenv("GODEBUG", "")

	curves := []struct {
		name  string
		curve ecdh.Curve
	}{
		{"X25519", ecdh.X25519()},
		{"P-256", ecdh.P256()},
		{"P-384", ecdh.P384()},
		{"P-521", ecdh.P521()},
	}
	for _, c := range curves {
		t.Run(c.name, func(t *testing.T) {
			first, err := generateECDHEKeyWithRand(&countingSource{}, c.curve)
			if err != nil {
				t.Fatal(err)
			}
			second, err := generateECDHEKeyWithRand(&countingSource{}, c.curve)
			if err != nil {
				t.Fatal(err)
			}
			if !first.Equal(second) {
				t.Fatal("same Config.Rand produced different keys: Config.Rand is being ignored")
			}
			other, err := generateECDHEKeyWithRand(&countingSource{n: 99}, c.curve)
			if err != nil {
				t.Fatal(err)
			}
			if first.Equal(other) {
				t.Fatal("different Config.Rand produced the same key")
			}
		})
	}

	t.Run("MLKEM768", func(t *testing.T) {
		first, err := generateMLKEMKeyWithRand768(&countingSource{})
		if err != nil {
			t.Fatal(err)
		}
		second, err := generateMLKEMKeyWithRand768(&countingSource{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Encapsulator().Bytes(), second.Encapsulator().Bytes()) {
			t.Fatal("same Config.Rand produced different ML-KEM keys")
		}
		other, err := generateMLKEMKeyWithRand768(&countingSource{n: 99})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(first.Encapsulator().Bytes(), other.Encapsulator().Bytes()) {
			t.Fatal("different Config.Rand produced the same ML-KEM key")
		}
	})

	// The default reader must still go through the standard library, so it
	// stays non-deterministic (and FIPS-approved).
	t.Run("DefaultReaderStaysRandom", func(t *testing.T) {
		cfg := &Config{}
		a, err := generateECDHEKeyWithRand(cfg.rand(), ecdh.X25519())
		if err != nil {
			t.Fatal(err)
		}
		b, err := generateECDHEKeyWithRand(cfg.rand(), ecdh.X25519())
		if err != nil {
			t.Fatal(err)
		}
		if a.Equal(b) {
			t.Fatal("default reader produced identical keys")
		}
	})

	if os.Getenv("GODEBUG") != "" {
		t.Fatalf("GODEBUG leaked into the test: %q", os.Getenv("GODEBUG"))
	}
}

// constantSource is a reader that always yields the same byte. crypto's
// CustomReader calls randutil.MaybeReadByte, which consumes zero or one byte at
// random, so only a constant source can be compared byte-for-byte against the
// standard library. That is also why uTLS's own derivation omits MaybeReadByte:
// callers who set Config.Rand want reproducibility.
type constantSource byte

func (c constantSource) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(c)
	}
	return len(b), nil
}

// TestConfigRandMatchesStdlib checks that uTLS's key derivation reproduces the
// standard library's byte-for-byte, so recorded handshakes stay valid.
func TestConfigRandMatchesStdlib(t *testing.T) {
	t.Setenv("GODEBUG", "cryptocustomrand=1")

	for _, c := range []struct {
		name  string
		curve ecdh.Curve
	}{
		{"X25519", ecdh.X25519()},
		{"P-256", ecdh.P256()},
		{"P-384", ecdh.P384()},
		{"P-521", ecdh.P521()},
	} {
		t.Run(c.name, func(t *testing.T) {
			want, err := c.curve.GenerateKey(constantSource(0x5a))
			if err != nil {
				t.Fatal(err)
			}
			got, err := generateECDHEKeyWithRand(constantSource(0x5a), c.curve)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(want) {
				t.Fatalf("uTLS key derivation differs from crypto/ecdh for %s", c.name)
			}
		})
	}

	t.Run("MLKEM768", func(t *testing.T) {
		seed := make([]byte, mlkem.SeedSize)
		constantSource(0x5a).Read(seed)
		want, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatal(err)
		}
		got, err := generateMLKEMKeyWithRand768(constantSource(0x5a))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Encapsulator().Bytes(), want.EncapsulationKey().Bytes()) {
			t.Fatal("uTLS ML-KEM seed derivation differs from crypto/mlkem")
		}
	})
}
