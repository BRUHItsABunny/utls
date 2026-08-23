package tls

import "time"

// testConfig is uTLS's shared test Config. Upstream replaced its equivalent
// with testConfigClient/testConfigServer in Go 1.27, but uTLS's recorded
// handshake tests depend on this exact shape: no ServerName (so no SNI is
// emitted), a zero Rand so key shares are reproducible, and a fixed Time.
var testConfig = &Config{
	Time:               func() time.Time { return time.Unix(0, 0) },
	Rand:               zeroSource{},
	InsecureSkipVerify: true,
	CipherSuites:       allCipherSuites(),
	CurvePreferences:   []CurveID{X25519, CurveP256, CurveP384, CurveP521},
	MinVersion:         VersionTLS10,
	MaxVersion:         VersionTLS13,
}

// [uTLS] uTLS does not vendor upstream's fips140_test.go, which depends on
// crypto/internal packages. These are the few helpers other test files in this
// package still need from it.

var testConfigFIPS140 = &Config{
	Time:         testTime,
	Certificates: []Certificate{testECDSAP256Cert, testRSAPSSCert, testEd25519Cert, testMLDSA44Cert, testMLDSA65Cert, testMLDSA87Cert},
	RootCAs:      testRootCertPool,
	ServerName:   "test.golang.example",
}

func isFIPSVersion(v uint16) bool {
	return v == VersionTLS12 || v == VersionTLS13
}

// allCipherSuites returns the IDs of every TLS 1.0-1.2 cipher suite. Upstream
// dropped this helper; uTLS tests still build configs from it.
func allCipherSuites() []uint16 {
	ids := make([]uint16, len(cipherSuites))
	for i, suite := range cipherSuites {
		ids[i] = suite.id
	}
	return ids
}
