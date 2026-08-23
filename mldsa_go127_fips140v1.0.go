//go:build go1.27 && !nomldsa && fips140v1.0

package tls

// The FIPS 140-3 Go Cryptographic Module v1.0.0 does not include ML-DSA, so
// crypto/mldsa's constructors and Verify always fail. Report ML-DSA as
// unsupported rather than negotiating signature algorithms we cannot use.
const nativeMLDSAAvailable = false
