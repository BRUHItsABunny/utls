package tls

import (
	"crypto"
	"crypto/mlkem"
	"errors"

	"golang.org/x/crypto/sha3"
)

// x25519PublicKeySize is the size of an X25519 public key. Upstream dropped
// this constant when key exchanges moved behind the keyExchange interface, but
// uTLS still needs it for the legacy X25519Kyber768Draft00 layout.
const x25519PublicKeySize = 32

// isHybridKeyExchange reports whether group carries a post-quantum KEM
// alongside a traditional ECDHE share, and therefore may use the separate
// ECDHE key that Chrome generates for the hybrid key share.
func isHybridKeyExchange(group CurveID) bool {
	switch group {
	case X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00:
		return true
	default:
		return false
	}
}

// uclientSharedSecret computes the TLS 1.3 shared secret from the server's key
// share. It wraps upstream's keyExchange with two uTLS behaviours:
//
//   - the legacy X25519Kyber768Draft00 group, which upstream never shipped and
//     uTLS keeps so older Chrome fingerprints stay reproducible; and
//   - a separate ECDHE key for the hybrid key share when the ClientHello was
//     built by uTLS, in line with Chrome, instead of reusing the standalone
//     X25519 key the way crypto/tls does.
func (hs *clientHandshakeStateTLS13) uclientSharedSecret() ([]byte, error) {
	serverShare := hs.serverHello.serverShare
	priv := hs.keyShareKeys
	if priv == nil {
		return nil, errors.New("tls: missing key share keys")
	}

	separateEcdhe := hs.uconn != nil &&
		hs.uconn.clientHelloBuildStatus == BuildByUtls &&
		priv.mlkemEcdhe != nil &&
		isHybridKeyExchange(serverShare.group)

	if serverShare.group == X25519Kyber768Draft00 {
		if priv.mlkem == nil {
			return nil, errors.New("tls: missing X25519Kyber768Draft00 key share")
		}
		if len(serverShare.data) != x25519PublicKeySize+mlkem.CiphertextSize768 {
			return nil, errors.New("tls: invalid server X25519Kyber768Draft00 key share")
		}
		ecdheKey := priv.ecdhe
		if separateEcdhe {
			ecdheKey = priv.mlkemEcdhe
		}
		sharedKey, err := getSharedKey(serverShare.data[:x25519PublicKeySize], ecdheKey)
		if err != nil {
			return nil, err
		}
		kyberShared, err := kyberDecapsulate(priv.mlkem, serverShare.data[x25519PublicKeySize:])
		if err != nil {
			return nil, errors.New("tls: invalid X25519Kyber768Draft00 server key share")
		}
		return append(sharedKey, kyberShared...), nil
	}

	ke, err := keyExchangeForCurveID(serverShare.group)
	if err != nil {
		return nil, err
	}
	if separateEcdhe {
		withSeparateEcdhe := *priv
		withSeparateEcdhe.ecdhe = priv.mlkemEcdhe
		priv = &withSeparateEcdhe
	}
	return ke.clientSharedSecret(priv, serverShare.data)
}

// kyberDecapsulate implements decapsulation according to Kyber Round 3.
func kyberDecapsulate(dk crypto.Decapsulator, c []byte) ([]byte, error) {
	K, err := dk.Decapsulate(c)
	if err != nil {
		return nil, err
	}
	return kyberSharedSecret(c, K), nil
}

func kyberSharedSecret(c, K []byte) []byte {
	// Package mlkem implements ML-KEM, which compared to Kyber removed a
	// final hashing step. Compute SHAKE-256(K || SHA3-256(c), 32) to match Kyber.
	// See https://words.filippo.io/mlkem768/#bonus-track-using-a-ml-kem-implementation-as-kyber-v3.
	h := sha3.NewShake256()
	h.Write(K)
	ch := sha3.New256()
	ch.Write(c)
	h.Write(ch.Sum(nil))
	out := make([]byte, 32)
	h.Read(out)
	return out
}
