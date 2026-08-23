package tls

import "crypto/fips140"

// goMLDSASupported reports whether this build can actually use ML-DSA.
//
// crypto/mldsa exists from Go 1.27 on, but it is stubbed out when building
// against the FIPS 140-3 Go Cryptographic Module v1.0.0, which predates
// ML-DSA: there its constructors and Verify only return errors. crypto/tls
// still advertises the ML-DSA signature schemes in that case (they are
// filtered later by isDisabledSignatureAlgorithm), so uTLS checks here before
// choosing a parrot whose ClientHello depends on ML-DSA.
func goMLDSASupported() bool {
	return fips140.Version() != "v1.0.0"
}
