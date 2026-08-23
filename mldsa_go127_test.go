//go:build go1.27 && !nomldsa

package tls

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

type mldsaTestKeyGen struct {
	name   string
	scheme SignatureScheme
	gen    func() (crypto.PublicKey, crypto.Signer, error)
}

func mldsaTestKeyGens() []mldsaTestKeyGen {
	generate := func(params mldsa.Parameters) func() (crypto.PublicKey, crypto.Signer, error) {
		return func() (crypto.PublicKey, crypto.Signer, error) {
			priv, err := mldsa.GenerateKey(params)
			if err != nil {
				return nil, nil, err
			}
			return priv.PublicKey(), priv, nil
		}
	}
	return []mldsaTestKeyGen{
		{"mldsa44", MLDSA44, generate(mldsa.MLDSA44())},
		{"mldsa65", MLDSA65, generate(mldsa.MLDSA65())},
		{"mldsa87", MLDSA87, generate(mldsa.MLDSA87())},
	}
}

// TestMLDSAPublicKeyIsNative checks that ML-DSA certificates parse into
// crypto/mldsa keys rather than needing the CIRCL fallback's SPKI patching.
func TestMLDSAPublicKeyIsNative(t *testing.T) {
	requireMLDSA(t)

	cert, err := X509KeyPair([]byte(testMLDSA44CertPEM), []byte(testingKeyToPrivateKeyPEM(testMLDSA44KeyPEM)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cert.Leaf.PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("Leaf.PublicKey = %T, want *mldsa.PublicKey", cert.Leaf.PublicKey)
	}
	if _, ok := cert.PrivateKey.(*mldsa.PrivateKey); !ok {
		t.Fatalf("PrivateKey = %T, want *mldsa.PrivateKey", cert.PrivateKey)
	}
	if got := cert.Leaf.PublicKeyAlgorithm; got != x509.MLDSA {
		t.Fatalf("PublicKeyAlgorithm = %v, want %v", got, x509.MLDSA)
	}
}

// TestMLDSAIssuedChainVerifies covers what the CIRCL fallback cannot do:
// verifying a chain whose intermediate and leaf are signed with ML-DSA.
func TestMLDSAIssuedChainVerifies(t *testing.T) {
	requireMLDSA(t)

	root, rootKey := mldsaTestCert(t, nil, nil, "ML-DSA Root")
	leaf, _ := mldsaTestCert(t, root, rootKey, "test.golang.example")

	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		DNSName:     "test.golang.example",
		CurrentTime: leaf.NotBefore.Add(time.Hour),
	}); err != nil {
		t.Fatalf("ML-DSA-issued chain failed to verify: %v", err)
	}
}

// mldsaTestCert issues an ML-DSA-65 certificate. With parent nil it is a
// self-signed CA; otherwise it is a leaf signed by parent using ML-DSA.
func mldsaTestCert(t *testing.T, parent *x509.Certificate, parentKey *mldsa.PrivateKey, name string) (*x509.Certificate, *mldsa.PrivateKey) {
	t.Helper()

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	signer, signerKey := tmpl, key
	if parent == nil {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames = []string{name}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		signer, signerKey = parent, parentKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, key.PublicKey(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := parseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}
