package ntru

import (
	"fmt"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func (p Params) buildRing() (*ring.Ring, error) {
	if p.N == 0 || (p.N&(p.N-1)) != 0 {
		return nil, fmt.Errorf("n must be a power of two")
	}
	if !p.Q.IsUint64() {
		return nil, fmt.Errorf("q does not fit in uint64")
	}
	return ring.NewRing(p.N, []uint64{p.Q.Uint64()})
}
