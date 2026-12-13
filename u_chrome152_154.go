package tls

import (
	crand "crypto/rand"
	"math"
	"math/big"
	"math/rand"
	"sync"
)

// chrome154TrustAnchorIDs returns the trust anchor IDs Chrome 154 advertises in
// its trust_anchors extension. A Chrome 154.0.8037.98 capture sent the same
// sorted list as Chrome 155, so this reuses chrome155TrustAnchorIDs. If a later
// capture shows the two diverging, give Chrome 154 its own list again.
func chrome154TrustAnchorIDs() [][]byte {
	return chrome155TrustAnchorIDs()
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
