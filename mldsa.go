package tls

// ML-DSA (FIPS 204) support has three backends, selected at build time:
//
//   - Go 1.27 and later: crypto/mldsa, via mldsa_go127.go. crypto/x509 handles
//     ML-DSA subject public keys and certificate signatures natively, so
//     ML-DSA certificates may be issued by ML-DSA CAs. Unavailable when
//     building against the FIPS 140-3 Go Cryptographic Module v1.0.0.
//   - Go 1.24 through 1.26: github.com/cloudflare/circl, via mldsa_circl.go.
//     Only the leaf public key is recovered; chain signatures still go through
//     crypto/x509, so ML-DSA leaves must be issued by classical CAs.
//   - The nomldsa build tag: no ML-DSA at all, via mldsa_off.go.
//
// Use goMLDSASupported to test at runtime whether a working backend is present.

import (
	"crypto"
	"errors"
)

func isMLDSAPublicKey(pub crypto.PublicKey) bool {
	_, ok := mldsaSignatureSchemeForPublicKey(pub)
	return ok
}

func signatureSchemesForMLDSAPublicKey(version uint16, pub crypto.PublicKey) []SignatureScheme {
	if version != VersionTLS13 {
		return nil
	}
	if sigAlg, ok := mldsaSignatureSchemeForPublicKey(pub); ok {
		return []SignatureScheme{sigAlg}
	}
	return nil
}

func unsupportedMLDSACertificateError(pub crypto.PublicKey) error {
	if isMLDSAPublicKey(pub) {
		return errors.New("tls: ML-DSA certificates require TLS 1.3")
	}
	return nil
}

func publicKeyMatchesMLDSAPrivateKey(pub crypto.PublicKey, priv crypto.PrivateKey) bool {
	if pub == nil || priv == nil {
		return false
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return false
	}
	pubEq, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	return pubEq.Equal(signer.Public())
}
