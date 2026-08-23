package tls

import (
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"
	crand "crypto/rand"
	"errors"
	"io"
)

// [uTLS]
//
// As of Go 1.27, the crypto packages ignore a caller-supplied io.Reader when
// generating keys: crypto/ecdh.Curve.GenerateKey and crypto/mlkem.GenerateKey*
// route through crypto/internal/rand.CustomReader, which returns the global
// DRBG unless GODEBUG=cryptocustomrand=1 is set. That silently disables
// Config.Rand for key shares, which uTLS relies on both for reproducible
// fingerprints and because Config.Rand is part of its public API.
//
// The constructors that take raw key bytes (NewPrivateKey, NewDecapsulationKey*)
// still honour what the caller gives them, so the helpers below reproduce the
// standard library's generation on top of those. They are used only when the
// caller actually set Config.Rand; with the default reader the standard library
// path is taken unchanged, so the FIPS-approved DRBG, BoringCrypto and
// FIPS-140-only enforcement all keep working as before.

// customRand returns r and true if r is a caller-supplied entropy source, or
// nil and false if it is the default crypto/rand.Reader.
func customRand(r io.Reader) (io.Reader, bool) {
	if r == nil || r == crand.Reader {
		return nil, false
	}
	return r, true
}

// nistKeySize is the length in bytes of a private scalar for curve, matching
// the length of the curve order N used by crypto/internal/fips140/ecdh.
func nistKeySize(curve ecdh.Curve) (int, bool) {
	switch curve {
	case ecdh.P256():
		return 32, true
	case ecdh.P384():
		return 48, true
	case ecdh.P521():
		return 66, true
	default:
		return 0, false
	}
}

// generateECDHEKeyWithRand generates an ECDHE key for curve, honouring a
// caller-supplied rand. See the note at the top of this file.
func generateECDHEKeyWithRand(rand io.Reader, curve ecdh.Curve) (*ecdh.PrivateKey, error) {
	r, custom := customRand(rand)
	if !custom {
		return curve.GenerateKey(rand)
	}

	if curve == ecdh.X25519() {
		// crypto/ecdh reads exactly the key size and clamps in NewPrivateKey.
		key := make([]byte, 32)
		if _, err := io.ReadFull(r, key); err != nil {
			return nil, err
		}
		return curve.NewPrivateKey(key)
	}

	size, ok := nistKeySize(curve)
	if !ok {
		return nil, errors.New("tls: internal error: unsupported curve")
	}
	// Key Pair Generation by Testing Candidates, NIST SP 800-56A Rev. 3,
	// Section 5.6.1.2.2, as implemented by crypto/internal/fips140/ecdh.
	for {
		key := make([]byte, size)
		if _, err := io.ReadFull(r, key); err != nil {
			return nil, err
		}
		// In tests rand returns all zeros, which NewPrivateKey rejects as it
		// generates the identity; flipping this bit matches the standard
		// library and crypto/elliptic.GenerateKey.
		key[1] ^= 0x42
		// P-521's order is not a whole number of bytes, so mask the excess.
		if size == 66 {
			key[0] &= 0b0000_0001
		}
		priv, err := curve.NewPrivateKey(key)
		if err != nil {
			continue
		}
		return priv, nil
	}
}

// generateMLKEMKeyWithRand generates an ML-KEM-768 decapsulation key,
// honouring a caller-supplied rand.
func generateMLKEMKeyWithRand768(rand io.Reader) (crypto.Decapsulator, error) {
	r, custom := customRand(rand)
	if !custom {
		return mlkem.GenerateKey768()
	}
	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	return mlkem.NewDecapsulationKey768(seed)
}

// generateMLKEMKeyWithRand1024 generates an ML-KEM-1024 decapsulation key,
// honouring a caller-supplied rand.
func generateMLKEMKeyWithRand1024(rand io.Reader) (crypto.Decapsulator, error) {
	r, custom := customRand(rand)
	if !custom {
		return mlkem.GenerateKey1024()
	}
	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	return mlkem.NewDecapsulationKey1024(seed)
}
