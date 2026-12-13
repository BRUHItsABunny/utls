package tls

import (
	crand "crypto/rand"
	"math"
	"math/big"
	"math/rand"
	"sync"
)

// chrome154TrustAnchorIDs returns the trust anchor IDs Chrome 154 advertises in
// its trust_anchors extension, captured from Chrome 154.0.8037.98. Each entry is
// the DER contents of a relative OID under 1.3.6.1.4.1. A fresh slice is
// returned so callers may modify the spec they receive.
func chrome154TrustAnchorIDs() [][]byte {
	return [][]byte{
		{0x82, 0xdf, 0x13, 0x02, 0x01},                   // 44947.2.1
		{0x82, 0xdf, 0x13, 0x02, 0x06},                   // 44947.2.6
		{0x82, 0xdf, 0x13, 0x02, 0x0d},                   // 44947.2.13
		{0x82, 0xdf, 0x13, 0x02, 0x0e},                   // 44947.2.14
		{0x82, 0xdf, 0x13, 0x02, 0x0f},                   // 44947.2.15
		{0x82, 0xdf, 0x13, 0x02, 0x12},                   // 44947.2.18
		{0x82, 0xdf, 0x13, 0x02, 0x13},                   // 44947.2.19
		{0x82, 0xdf, 0x13, 0x02, 0x14},                   // 44947.2.20
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07}, // 52580.200109.1.7
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08}, // 52580.200109.1.8
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09}, // 52580.200109.1.9
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a}, // 52580.200109.1.10
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b}, // 52580.200109.1.11
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c}, // 52580.200109.1.12
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d}, // 52580.200109.1.13
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12}, // 52580.200109.1.18
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13}, // 52580.200109.1.19
		{0xd6, 0x79, 0x09, 0x01},                         // 11129.9.1
		{0xd6, 0x79, 0x09, 0x04},                         // 11129.9.4
		{0xd6, 0x79, 0x09, 0x05},                         // 11129.9.5
		{0xd6, 0x79, 0x09, 0x06},                         // 11129.9.6
		{0xd6, 0x79, 0x09, 0x07},                         // 11129.9.7
		{0xd6, 0x79, 0x09, 0x08},                         // 11129.9.8
		{0xd6, 0x79, 0x09, 0x0a},                         // 11129.9.10
		{0xd6, 0x79, 0x09, 0x0b},                         // 11129.9.11
		{0xd6, 0x79, 0x09, 0x0c},                         // 11129.9.12
		{0xd6, 0x79, 0x09, 0x0d},                         // 11129.9.13
		{0xd6, 0x79, 0x09, 0x0f},                         // 11129.9.15
	}
}

var chrome152TrustAnchorOrder struct {
	once sync.Once
	ids  [][]byte
}

// chrome152TrustAnchorIDs returns the same trust anchor IDs as
// chrome154TrustAnchorIDs, in an order that is shuffled once per process.
// Chrome 152 and 153 shuffled the list once per browser session, so every
// connection from the same session advertised the same order; Chrome 154
// started sorting it.
func chrome152TrustAnchorIDs() [][]byte {
	chrome152TrustAnchorOrder.once.Do(func() {
		ids := chrome154TrustAnchorIDs()
		var r *rand.Rand
		if seed, err := crand.Int(crand.Reader, big.NewInt(math.MaxInt64)); err == nil {
			r = rand.New(rand.NewSource(seed.Int64()))
		} else {
			// warning: random could be deterministic
			r = rand.New(rand.NewSource(rand.Int63()))
		}
		r.Shuffle(len(ids), func(i, j int) {
			ids[i], ids[j] = ids[j], ids[i]
		})
		chrome152TrustAnchorOrder.ids = ids
	})

	ids := make([][]byte, len(chrome152TrustAnchorOrder.ids))
	for i, id := range chrome152TrustAnchorOrder.ids {
		ids[i] = append([]byte(nil), id...)
	}
	return ids
}
