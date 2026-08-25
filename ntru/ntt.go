package ntru

import (
	"github.com/tuneinsight/lattigo/v4/ring"
)

func toNTT(r *ring.Ring, a *ring.Poly) {
	r.NTT(a, a)
}

func fromNTT(r *ring.Ring, a *ring.Poly) {
	r.InvNTT(a, a)
}

func mulNTT(r *ring.Ring, a, b, out *ring.Poly) {
	r.MulCoeffsMontgomery(a, b, out)
}

// ConvolveModQ computes negacyclic polynomial multiplication modulo Q.
func ConvolveModQ(a, b ModQPoly, p Params) (ModQPoly, error) {
	ringQ, err := p.buildRing()
	if err != nil {
		return ModQPoly{}, err
	}
	polyA := toRingPoly(a, ringQ)
	polyB := toRingPoly(b, ringQ)
	ringQ.MForm(polyA, polyA)
	ringQ.MForm(polyB, polyB)
	toNTT(ringQ, polyA)
	toNTT(ringQ, polyB)
	product := ringQ.NewPoly()
	mulNTT(ringQ, polyA, polyB, product)
	fromNTT(ringQ, product)
	ringQ.InvMForm(product, product)
	return fromRingPoly(product, p), nil
}
