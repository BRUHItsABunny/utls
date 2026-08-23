//go:build !nomldsa

package tls

import (
	"crypto"
	"testing"
)

// mldsaTestKeyGens is provided per ML-DSA backend: crypto/mldsa on Go 1.27 and
// later (mldsa_go127_test.go), CIRCL on older toolchains (mldsa_circl_test.go).

func TestLegacyTypeAndHashRejectsMLDSA(t *testing.T) {
	requireMLDSA(t)

	pub, _, err := mldsaTestKeyGens()[0].gen()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := legacyTypeAndHashFromPublicKey(pub); err == nil {
		t.Fatal("legacy signature path accepted ML-DSA")
	}
}

func TestMLDSAVerifyHandshakeSignature(t *testing.T) {
	requireMLDSA(t)

	for _, test := range mldsaTestKeyGens() {
		t.Run(test.name, func(t *testing.T) {
			pub, priv, err := test.gen()
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := mldsaSignatureSchemeForPublicKey(pub); !ok || got != test.scheme {
				t.Fatalf("mldsaSignatureSchemeForPublicKey(%T) = %v, %v; want %v, true", pub, got, ok, test.scheme)
			}
			if !isMLDSAPrivateKey(priv) {
				t.Fatalf("isMLDSAPrivateKey(%T) = false, want true", priv)
			}
			msg := []byte("uTLS ML-DSA CertificateVerify input")
			sig, err := priv.Sign(nil, msg, crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyMLDSAHandshakeSignature(pub, msg, sig); err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
			sig[0] ^= 0x80
			if err := verifyMLDSAHandshakeSignature(pub, msg, sig); err == nil {
				t.Fatal("invalid signature accepted")
			}
		})
	}
}

func TestVerifyHandshakeSignatureMLDSARequiresDirectSigning(t *testing.T) {
	requireMLDSA(t)

	pub, priv, err := mldsaTestKeyGens()[0].gen()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("uTLS ML-DSA CertificateVerify input")
	sig, err := priv.Sign(nil, msg, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyHandshakeSignature(signatureMLDSA, pub, crypto.SHA256, msg, sig); err == nil {
		t.Fatal("ML-DSA signature accepted with a pre-hash function")
	}
}

func TestSelectSignatureSchemeMLDSARequiresTLS13(t *testing.T) {
	requireMLDSA(t)

	cert, err := X509KeyPair([]byte(testMLDSA44CertPEM), []byte(testingKeyToPrivateKeyPEM(testMLDSA44KeyPEM)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selectSignatureScheme(VersionTLS12, &cert, []SignatureScheme{MLDSA44}); err == nil {
		t.Fatal("TLS 1.2 selected ML-DSA signature scheme")
	}
	got, err := selectSignatureScheme(VersionTLS13, &cert, []SignatureScheme{MLDSA44})
	if err != nil {
		t.Fatal(err)
	}
	if got != MLDSA44 {
		t.Fatalf("selected %v, want %v", got, MLDSA44)
	}
}
