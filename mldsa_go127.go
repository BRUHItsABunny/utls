//go:build go1.27 && !nomldsa

package tls

// ML-DSA support backed by the standard library's crypto/mldsa, added in Go
// 1.27. Unlike the CIRCL-backed fallback used on older toolchains (see
// mldsa_circl.go), crypto/x509 understands ML-DSA natively here, so ML-DSA
// certificates parse without patching and ML-DSA-issued chains verify.

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
)

func goMLDSASupported() bool {
	return nativeMLDSAAvailable
}

func defaultMLDSASignatureAlgorithms() []SignatureScheme {
	if !nativeMLDSAAvailable {
		return nil
	}
	return []SignatureScheme{MLDSA44, MLDSA65, MLDSA87}
}

func mldsaSignatureSchemeForPublicKey(pub crypto.PublicKey) (SignatureScheme, bool) {
	if !nativeMLDSAAvailable {
		return 0, false
	}
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return 0, false
	}
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return MLDSA44, true
	case mldsa.MLDSA65():
		return MLDSA65, true
	case mldsa.MLDSA87():
		return MLDSA87, true
	}
	return 0, false
}

func isMLDSAPrivateKey(priv crypto.PrivateKey) bool {
	if !nativeMLDSAAvailable {
		return false
	}
	_, ok := priv.(*mldsa.PrivateKey)
	return ok
}

func verifyMLDSAHandshakeSignature(pubkey crypto.PublicKey, signed, sig []byte) error {
	pub, ok := pubkey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("tls: expected ML-DSA public key, got %T", pubkey)
	}
	if err := mldsa.Verify(pub, signed, sig, nil); err != nil {
		return errors.New("tls: invalid ML-DSA signature")
	}
	return nil
}

// parseCertificate is a thin wrapper over x509.ParseCertificate: crypto/x509
// recognizes ML-DSA subject public keys and verifies ML-DSA chain signatures
// on its own, so no post-parse fixups are needed.
func parseCertificate(der []byte) (*x509.Certificate, error) {
	return x509.ParseCertificate(der)
}

func parseMLDSAPrivateKey(der []byte) (crypto.PrivateKey, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	if !isMLDSAPrivateKey(key) {
		return nil, fmt.Errorf("tls: parsed PKCS#8 key is %T, not ML-DSA", key)
	}
	return key, nil
}

// mldsaChainVerificationSupported reports whether crypto/x509 can verify
// certificate signatures made with ML-DSA, i.e. whether an ML-DSA certificate
// may be issued by an ML-DSA CA rather than only by a classical one.
const mldsaChainVerificationSupported = nativeMLDSAAvailable
