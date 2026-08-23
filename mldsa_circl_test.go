//go:build !go1.27 && !nomldsa

package tls

import (
	"crypto"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type mldsaTestKeyGen struct {
	name   string
	scheme SignatureScheme
	gen    func() (crypto.PublicKey, crypto.Signer, error)
}

func mldsaTestKeyGens() []mldsaTestKeyGen {
	return []mldsaTestKeyGen{
		{"mldsa44", MLDSA44, func() (crypto.PublicKey, crypto.Signer, error) {
			pub, priv, err := mldsa44.GenerateKey(nil)
			return pub, priv, err
		}},
		{"mldsa65", MLDSA65, func() (crypto.PublicKey, crypto.Signer, error) {
			pub, priv, err := mldsa65.GenerateKey(nil)
			return pub, priv, err
		}},
		{"mldsa87", MLDSA87, func() (crypto.PublicKey, crypto.Signer, error) {
			pub, priv, err := mldsa87.GenerateKey(nil)
			return pub, priv, err
		}},
	}
}
