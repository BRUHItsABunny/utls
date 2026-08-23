//go:build go1.27 && !nomldsa && !fips140v1.0

package tls

// crypto/mldsa is unavailable when building against the FIPS 140-3 Go
// Cryptographic Module v1.0.0, which predates ML-DSA. Everything else has it.
const nativeMLDSAAvailable = true
