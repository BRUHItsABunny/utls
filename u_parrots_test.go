package tls

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"reflect"
	"slices"
	"testing"
)

type incrementingSource struct {
	next byte
}

func (s *incrementingSource) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = s.next
		s.next++
	}
	return len(b), nil
}

func findKeyShareExtension(t *testing.T, exts []TLSExtension) *KeyShareExtension {
	t.Helper()

	for _, ext := range exts {
		if keyShareExt, ok := ext.(*KeyShareExtension); ok {
			return keyShareExt
		}
	}

	t.Fatal("key_share extension not found")
	return nil
}

func findKeyShareData(t *testing.T, keyShareExt *KeyShareExtension, group CurveID) []byte {
	t.Helper()

	for _, keyShare := range keyShareExt.KeyShares {
		if keyShare.Group == group {
			return keyShare.Data
		}
	}

	t.Fatalf("key_share for group %v not found", group)
	return nil
}

func newTestUConnWithIncrementingRand() *UConn {
	return UClient(&net.TCPConn{}, &Config{
		ServerName: "example.com",
		Rand:       &incrementingSource{},
	}, HelloCustom)
}

func fingerprintsWithHybridClassicalKeyShareReuse() []ClientHelloID {
	return []ClientHelloID{
		HelloFirefox_148,
	}
}

func TestParrotFingerprintsReuseHybridClassicalKeyShare(t *testing.T) {
	for _, helloID := range fingerprintsWithHybridClassicalKeyShareReuse() {
		t.Run(helloID.Str(), func(t *testing.T) {
			spec, err := UTLSIdToSpec(helloID)
			if err != nil {
				t.Fatalf("unexpected error creating %s spec: %v", helloID.Str(), err)
			}

			uconn := newTestUConnWithIncrementingRand()
			if err := uconn.ApplyPreset(&spec); err != nil {
				t.Fatalf("unexpected error applying %s spec: %v", helloID.Str(), err)
			}

			keyShareExt := findKeyShareExtension(t, uconn.Extensions)
			hybridData := findKeyShareData(t, keyShareExt, X25519MLKEM768)
			classicalData := findKeyShareData(t, keyShareExt, X25519)

			if len(hybridData) < x25519PublicKeySize {
				t.Fatalf("hybrid keyshare is too short: got %d bytes", len(hybridData))
			}
			hybridClassicalPart := hybridData[len(hybridData)-x25519PublicKeySize:]
			if !bytes.Equal(hybridClassicalPart, classicalData) {
				t.Fatalf("expected %s to reuse classical keyshare: hybrid classical part != X25519 keyshare", helloID.Str())
			}

			keys := uconn.HandshakeState.State13.KeyShareKeys
			if keys == nil || keys.MlkemEcdhe == nil || keys.Ecdhe == nil {
				t.Fatal("expected both hybrid and classical ECDHE private keys to be set")
			}
			if keys.MlkemEcdhe != keys.Ecdhe {
				t.Fatalf("expected %s hybrid/classical keyshares to reuse the same ECDHE private key", helloID.Str())
			}
		})
	}
}

func TestHybridClassicalKeySharesAreIndependentByDefault(t *testing.T) {
	spec := ClientHelloSpec{
		TLSVersMin: VersionTLS12,
		TLSVersMax: VersionTLS13,
		CipherSuites: []uint16{
			TLS_AES_128_GCM_SHA256,
		},
		CompressionMethods: []uint8{compressionNone},
		Extensions: []TLSExtension{
			&SupportedCurvesExtension{
				Curves: []CurveID{
					X25519MLKEM768,
					X25519,
				},
			},
			&KeyShareExtension{
				KeyShares: []KeyShare{
					{
						Group: X25519MLKEM768,
					},
					{
						Group: X25519,
					},
				},
			},
			&SupportedVersionsExtension{
				Versions: []uint16{
					VersionTLS13,
					VersionTLS12,
				},
			},
		},
	}

	uconn := newTestUConnWithIncrementingRand()
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("unexpected error applying independent keyshare spec: %v", err)
	}

	keyShareExt := findKeyShareExtension(t, uconn.Extensions)
	hybridData := findKeyShareData(t, keyShareExt, X25519MLKEM768)
	classicalData := findKeyShareData(t, keyShareExt, X25519)

	if len(hybridData) < x25519PublicKeySize {
		t.Fatalf("hybrid keyshare is too short: got %d bytes", len(hybridData))
	}
	hybridClassicalPart := hybridData[len(hybridData)-x25519PublicKeySize:]
	if bytes.Equal(hybridClassicalPart, classicalData) {
		t.Fatalf("expected independent keyshares by default: hybrid classical part == X25519 keyshare")
	}

	keys := uconn.HandshakeState.State13.KeyShareKeys
	if keys == nil || keys.MlkemEcdhe == nil || keys.Ecdhe == nil {
		t.Fatal("expected both hybrid and classical ECDHE private keys to be set")
	}
	if keys.MlkemEcdhe == keys.Ecdhe {
		t.Fatal("expected independent keyshares by default: hybrid/classical ECDHE private keys should differ")
	}
}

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

func hasTrustAnchorsExtension(exts []TLSExtension) bool {
	for _, ext := range exts {
		if genericExt, ok := ext.(*GenericExtension); ok && genericExt.Id == 0xca34 {
			return true
		}
		if reflect.TypeOf(ext).String() == "*tls.TrustAnchorsExtension" {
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
	spec, err := UTLSIdToSpec(HelloChrome_150)
	if err != nil {
		t.Fatalf("unexpected error creating Chrome 150 spec: %v", err)
	}

	sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
	expected := expectedChrome150SignatureAlgorithms()
	if !slices.Equal(sigAlgs, expected) {
		t.Fatalf("unexpected Chrome 150 signature algorithms:\nwant %v\ngot  %v", expected, sigAlgs)
	}
	if !hasApplicationSettingsNewExtension(spec.Extensions) {
		t.Fatal("expected Chrome 150 to keep the new ALPS extension codepoint")
	}
	if hasTrustAnchorsExtension(spec.Extensions) {
		t.Fatal("expected Chrome 150 not to advertise the trust anchors extension")
	}
}

func TestHelloChromeAutoTracksGoMLDSASupport(t *testing.T) {
	expected := HelloChrome_133
	if goMLDSASupported() {
		expected = HelloChrome_154
	}
	if HelloChrome_Auto != expected {
		t.Fatalf("unexpected HelloChrome_Auto: want %s, got %s", expected.Str(), HelloChrome_Auto.Str())
	}
}

func TestHelloChrome150PSKPrependsMLDSASignatureAlgorithms(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_150_PSK)
	if err != nil {
		t.Fatalf("unexpected error creating Chrome 150 PSK spec: %v", err)
	}

	sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
	expected := expectedChrome150SignatureAlgorithms()
	if !slices.Equal(sigAlgs, expected) {
		t.Fatalf("unexpected Chrome 150 PSK signature algorithms:\nwant %v\ngot  %v", expected, sigAlgs)
	}
	if !hasApplicationSettingsNewExtension(spec.Extensions) {
		t.Fatal("expected Chrome 150 PSK to keep the new ALPS extension codepoint")
	}
	if hasTrustAnchorsExtension(spec.Extensions) {
		t.Fatal("expected Chrome 150 PSK not to advertise the trust anchors extension")
	}
	if !hasPreSharedKeyExtension(spec.Extensions) {
		t.Fatal("expected Chrome 150 PSK to keep the pre-shared key extension")
	}
}

func expectedChrome152SignatureAlgorithms() []SignatureScheme {
	return append([]SignatureScheme{GREASE_PLACEHOLDER}, expectedChrome150SignatureAlgorithms()...)
}

func TestHelloChrome152GREASEsSignatureAlgorithmsAndShufflesTrustAnchors(t *testing.T) {
	for _, helloID := range []ClientHelloID{HelloChrome_152, HelloChrome_152_PSK} {
		t.Run(helloID.Str(), func(t *testing.T) {
			spec, err := UTLSIdToSpec(helloID)
			if err != nil {
				t.Fatalf("unexpected error creating %s spec: %v", helloID.Str(), err)
			}

			sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
			expected := expectedChrome152SignatureAlgorithms()
			if !slices.Equal(sigAlgs, expected) {
				t.Fatalf("unexpected %s signature algorithms:\nwant %v\ngot  %v", helloID.Str(), expected, sigAlgs)
			}
			if !hasApplicationSettingsNewExtension(spec.Extensions) {
				t.Fatalf("expected %s to keep the new ALPS extension codepoint", helloID.Str())
			}
			ta := findTrustAnchorsExtension(spec.Extensions)
			if ta == nil {
				t.Fatalf("expected %s to advertise the trust anchors extension", helloID.Str())
			}
			sorted := slices.Clone(ta.TrustAnchors)
			slices.SortFunc(sorted, bytes.Compare)
			if want := chrome154TrustAnchorIDs(); !slices.EqualFunc(sorted, want, bytes.Equal) {
				t.Fatalf("expected %s to advertise the same trust anchor IDs as Chrome 154", helloID.Str())
			}

			// Chrome 152-153 shuffled the list once per session, so the order
			// must be stable across specs built in the same process.
			again, err := UTLSIdToSpec(helloID)
			if err != nil {
				t.Fatalf("unexpected error creating %s spec: %v", helloID.Str(), err)
			}
			if !slices.EqualFunc(findTrustAnchorsExtension(again.Extensions).TrustAnchors, ta.TrustAnchors, bytes.Equal) {
				t.Fatalf("expected %s trust anchor order to be stable within a session", helloID.Str())
			}
			if wantPSK := helloID == HelloChrome_152_PSK; hasPreSharedKeyExtension(spec.Extensions) != wantPSK {
				t.Fatalf("%s: pre-shared key extension present = %v, want %v", helloID.Str(), !wantPSK, wantPSK)
			}
		})
	}
}

func TestApplyPresetReGREASEsSignatureAlgorithms(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_152)
	if err != nil {
		t.Fatalf("unexpected error creating Chrome 152 spec: %v", err)
	}

	uconn := newTestUConnWithIncrementingRand()
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("unexpected error applying Chrome 152 spec: %v", err)
	}

	sigAlgs := findSignatureAlgorithmsExtension(t, uconn.Extensions)
	want := SignatureScheme(GetBoringGREASEValue(uconn.greaseSeed, ssl_grease_signature_algorithm))
	if sigAlgs[0] != want {
		t.Fatalf("expected first signature algorithm to be GREASE value %#04x, got %#04x", uint16(want), uint16(sigAlgs[0]))
	}
	if !isGREASEUint16(uint16(sigAlgs[0])) {
		t.Fatalf("first signature algorithm %#04x is not a GREASE value", uint16(sigAlgs[0]))
	}
	for _, scheme := range sigAlgs[1:] {
		if isGREASEUint16(uint16(scheme)) {
			t.Fatalf("unexpected extra GREASE signature algorithm %#04x", uint16(scheme))
		}
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("unexpected error building Chrome 152 handshake state: %v", err)
	}
	if !slices.Equal(uconn.HandshakeState.Hello.SupportedSignatureAlgorithms, sigAlgs) {
		t.Fatal("expected handshake hello signature algorithms to match the re-GREASEd extension")
	}
}

// chrome154TrustAnchorsWire is the full trust_anchors extension (type, length
// and body) captured from a Chrome 154.0.8037.98 ClientHello.
const chrome154TrustAnchorsWire = "" +
	"ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582" +
	"df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708" +
	"839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b" +
	"2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d01120883" +
	"9a648c9b2d011304d679090104d679090404d679090504d679090604d6790907" +
	"04d679090804d679090a04d679090b04d679090c04d679090d04d679090f"

func TestHelloChrome154SendsCapturedTrustAnchors(t *testing.T) {
	want, err := hex.DecodeString(chrome154TrustAnchorsWire)
	if err != nil {
		t.Fatal(err)
	}

	for _, helloID := range []ClientHelloID{HelloChrome_154, HelloChrome_154_PSK} {
		t.Run(helloID.Str(), func(t *testing.T) {
			spec, err := UTLSIdToSpec(helloID)
			if err != nil {
				t.Fatalf("unexpected error creating %s spec: %v", helloID.Str(), err)
			}

			sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
			if expected := expectedChrome152SignatureAlgorithms(); !slices.Equal(sigAlgs, expected) {
				t.Fatalf("unexpected %s signature algorithms:\nwant %v\ngot  %v", helloID.Str(), expected, sigAlgs)
			}
			if wantPSK := helloID == HelloChrome_154_PSK; hasPreSharedKeyExtension(spec.Extensions) != wantPSK {
				t.Fatalf("%s: pre-shared key extension present = %v, want %v", helloID.Str(), !wantPSK, wantPSK)
			}

			var ta *TrustAnchorsExtension
			for _, ext := range spec.Extensions {
				if e, ok := ext.(*TrustAnchorsExtension); ok {
					ta = e
				}
			}
			if ta == nil {
				t.Fatalf("expected %s to advertise the trust anchors extension", helloID.Str())
			}
			got := make([]byte, ta.Len())
			if _, err := ta.Read(got); err != nil && err != io.EOF {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s trust_anchors does not match Chrome 154 capture:\nwant %x\ngot  %x", helloID.Str(), want, got)
			}
		})
	}
}

// TestChromeTrustAnchorsAndSigalgGREASEMatrix pins which Chrome parrots send
// the trust_anchors extension and signature algorithm GREASE.
//
// kTLSTrustAnchorIDs was disabled by default before Chrome 152 and only
// enabled through field trials, so earlier parrots omit trust_anchors. Chrome
// 152-153 sent every known trust anchor ID in an order shuffled once per
// session; Chrome 154 sorts the list. Signature algorithm GREASE starts at
// Chrome 152.
func TestChromeTrustAnchorsAndSigalgGREASEMatrix(t *testing.T) {
	const (
		absent = iota
		populated
	)
	for _, tc := range []struct {
		id           ClientHelloID
		trustAnchors int
		sigalgGREASE bool
	}{
		{HelloChrome_133, absent, false},
		{HelloChrome_146, absent, false},
		{HelloChrome_146_PSK, absent, false},
		{HelloChrome_150, absent, false},
		{HelloChrome_150_PSK, absent, false},
		{HelloChrome_152, populated, true},
		{HelloChrome_152_PSK, populated, true},
		{HelloChrome_154, populated, true},
		{HelloChrome_154_PSK, populated, true},
	} {
		t.Run(tc.id.Str(), func(t *testing.T) {
			spec, err := UTLSIdToSpec(tc.id)
			if err != nil {
				t.Fatalf("UTLSIdToSpec(%s): %v", tc.id.Str(), err)
			}

			ta := findTrustAnchorsExtension(spec.Extensions)
			switch tc.trustAnchors {
			case absent:
				if hasTrustAnchorsExtension(spec.Extensions) {
					t.Fatal("expected no trust_anchors extension")
				}
			case populated:
				if ta == nil || len(ta.TrustAnchors) == 0 {
					t.Fatal("expected a populated trust_anchors extension")
				}
			}

			sigAlgs := findSignatureAlgorithmsExtension(t, spec.Extensions)
			if got := isGREASEUint16(uint16(sigAlgs[0])); got != tc.sigalgGREASE {
				t.Fatalf("signature algorithm GREASE = %v, want %v", got, tc.sigalgGREASE)
			}
		})
	}
}
