package tls

import (
	"slices"
	"testing"
)

func findSignatureAlgorithmsExtension(t *testing.T, exts []TLSExtension) []SignatureScheme {
	t.Helper()

	for _, ext := range exts {
		if sigExt, ok := ext.(*SignatureAlgorithmsExtension); ok {
			return sigExt.SupportedSignatureAlgorithms
		}
	}

	t.Fatal("signature_algorithms extension not found")
	return nil
}

func hasApplicationSettingsNewExtension(exts []TLSExtension) bool {
	for _, ext := range exts {
		if _, ok := ext.(*ApplicationSettingsExtensionNew); ok {
			return true
		}
	}
	return false
}

func hasPreSharedKeyExtension(exts []TLSExtension) bool {
	for _, ext := range exts {
		if _, ok := ext.(*UtlsPreSharedKeyExtension); ok {
			return true
		}
	}
	return false
}

func findTrustAnchorsExtension(exts []TLSExtension) *TrustAnchorsExtension {
	for _, ext := range exts {
		if ta, ok := ext.(*TrustAnchorsExtension); ok {
			return ta
		}
	}
	return nil
}

func hasTrustAnchorsExtension(exts []TLSExtension) bool {
	for _, ext := range exts {
		if genericExt, ok := ext.(*GenericExtension); ok && genericExt.Id == utlsExtensionTrustAnchors {
			return true
		}
	}
	return findTrustAnchorsExtension(exts) != nil
}

func expectedChrome150SignatureAlgorithms() []SignatureScheme {
	return []SignatureScheme{
		MLDSA44,
		MLDSA65,
		MLDSA87,
		ECDSAWithP256AndSHA256,
		PSSWithSHA256,
		PKCS1WithSHA256,
		ECDSAWithP384AndSHA384,
		PSSWithSHA384,
		PKCS1WithSHA384,
		PSSWithSHA512,
		PKCS1WithSHA512,
	}
}

func TestHelloChrome150PrependsMLDSASignatureAlgorithms(t *testing.T) {
	for _, helloID := range []ClientHelloID{HelloChrome_150, HelloChrome_150_PSK} {
		t.Run(helloID.Str(), func(t *testing.T) {
			spec, err := UTLSIdToSpec(helloID)
			if err != nil {
				t.Fatalf("unexpected error creating %s spec: %v", helloID.Str(), err)
			}

			sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
			if expected := expectedChrome150SignatureAlgorithms(); !slices.Equal(sigAlgs, expected) {
				t.Fatalf("unexpected %s signature algorithms:\nwant %v\ngot  %v", helloID.Str(), expected, sigAlgs)
			}
			if !hasApplicationSettingsNewExtension(spec.Extensions) {
				t.Fatalf("expected %s to keep the new ALPS extension codepoint", helloID.Str())
			}
			if hasTrustAnchorsExtension(spec.Extensions) {
				t.Fatalf("expected %s not to advertise the trust anchors extension", helloID.Str())
			}
			if wantPSK := helloID == HelloChrome_150_PSK; hasPreSharedKeyExtension(spec.Extensions) != wantPSK {
				t.Fatalf("%s: pre-shared key extension present = %v, want %v", helloID.Str(), !wantPSK, wantPSK)
			}
		})
	}
}

// TestHelloChrome146And150Handshake checks that Chrome 146 and 150 ClientHellos complete a
// TLS 1.3 handshake now that ML-DSA comes from Go's crypto/mldsa.
func TestHelloChrome146And150Handshake(t *testing.T) {
	for _, helloID := range []ClientHelloID{HelloChrome_146, HelloChrome_150} {
		t.Run(helloID.Str(), func(t *testing.T) {
			clientConn, serverConn := localPipe(t)
			defer clientConn.Close()
			defer serverConn.Close()

			clientConfig := testConfigClient.Clone()
			clientConfig.InsecureSkipVerify = true
			client := UClient(clientConn, clientConfig, helloID)
			server := Server(serverConn, testConfigServer.Clone())

			errc := make(chan error, 1)
			go func() { errc <- server.Handshake() }()
			if err := client.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			if err := <-errc; err != nil {
				t.Fatalf("server handshake: %v", err)
			}
			if v := client.ConnectionState().Version; v != VersionTLS13 {
				t.Fatalf("negotiated version %#04x, want TLS 1.3", v)
			}
		})
	}
}
