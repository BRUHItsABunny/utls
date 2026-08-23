package tls

type HPKERawPublicKey = []byte
type HPKE_KEM_ID = uint16  // RFC 9180
type HPKE_KDF_ID = uint16  // RFC 9180
type HPKE_AEAD_ID = uint16 // RFC 9180

type HPKESymmetricCipherSuite struct {
	KdfId  HPKE_KDF_ID
	AeadId HPKE_AEAD_ID
}

// RFC 9180 algorithm identifiers. crypto/hpke looks these up by numeric ID
// through NewKEM/NewKDF/NewAEAD rather than exporting named constants.
const (
	hpkeDHKEM_X25519_HKDF_SHA256 HPKE_KEM_ID  = 0x0020
	hpkeKDF_HKDF_SHA256          HPKE_KDF_ID  = 0x0001
	hpkeAEAD_AES_128_GCM         HPKE_AEAD_ID = 0x0001
	hpkeAEAD_AES_256_GCM         HPKE_AEAD_ID = 0x0002
	hpkeAEAD_ChaCha20Poly1305    HPKE_AEAD_ID = 0x0003
)

const defaultHpkeKdf = hpkeKDF_HKDF_SHA256
const defaultHpkeKem = hpkeDHKEM_X25519_HKDF_SHA256
const defaultHpkeAead = hpkeAEAD_AES_128_GCM

var dummyX25519PublicKey = []byte{
	143, 38, 37, 36, 12, 6, 229, 30, 140, 27, 167, 73, 26, 100, 203, 107, 216,
	81, 163, 222, 52, 211, 54, 210, 46, 37, 78, 216, 157, 97, 241, 244,
}

// cipherLen returns the length of a ciphertext corresponding to a message of
// length mLen.
func cipherLen(a uint16, mLen int) int {
	switch a {
	case hpkeAEAD_AES_128_GCM, hpkeAEAD_AES_256_GCM, hpkeAEAD_ChaCha20Poly1305:
		return mLen + 16
	default:
		panic("hpke: invalid AEAD identifier")
	}
}
