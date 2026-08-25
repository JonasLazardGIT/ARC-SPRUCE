package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// publicInputs is the internal union consumed by the shared retained proof
// pipeline. Public callers use the phase-specific IssuanceStatement and
// ShowingStatement types instead.
type publicInputs struct {
	Com            []*ring.Poly
	CM             [][]*ring.Poly
	AS             [][]*ring.Poly
	A              [][]*ring.Poly
	B              []*ring.Poly
	Tag            []int64
	BoundB         int64
	X0Len          int
	SignatureBound int64
	HashInputBound int64
	RingDegree     int
	HashRelation   string
	IntGenISIS     bool
	ProfileBinding credential.ProfileTranscriptBinding
}

// clonePublicInputsOwned returns an independently owned public statement for
// reusable prepared contexts. publicInputs is otherwise a shallow value: its
// slices, polynomials, and profile-binding byte slices remain caller-owned.
func clonePublicInputsOwned(in publicInputs) publicInputs {
	clonePoly := func(poly *ring.Poly) *ring.Poly {
		if poly == nil {
			return nil
		}
		return poly.CopyNew()
	}
	clonePolys := func(polys []*ring.Poly) []*ring.Poly {
		if polys == nil {
			return nil
		}
		out := make([]*ring.Poly, len(polys))
		for i, poly := range polys {
			out[i] = clonePoly(poly)
		}
		return out
	}
	cloneMatrix := func(matrix [][]*ring.Poly) [][]*ring.Poly {
		if matrix == nil {
			return nil
		}
		out := make([][]*ring.Poly, len(matrix))
		for i := range matrix {
			out[i] = clonePolys(matrix[i])
		}
		return out
	}

	out := in
	out.Com = clonePolys(in.Com)
	out.CM = cloneMatrix(in.CM)
	out.AS = cloneMatrix(in.AS)
	out.A = cloneMatrix(in.A)
	out.B = clonePolys(in.B)
	out.Tag = append([]int64(nil), in.Tag...)
	out.ProfileBinding.FieldProfile = append([]byte(nil), in.ProfileBinding.FieldProfile...)
	out.ProfileBinding.PRFParameters = append([]byte(nil), in.ProfileBinding.PRFParameters...)
	out.ProfileBinding.ProfileManifest = append([]byte(nil), in.ProfileBinding.ProfileManifest...)
	return out
}

func publicInputsWithRingDegree(pub publicInputs, ringDegree int) (publicInputs, error) {
	if ringDegree <= 0 {
		return pub, nil
	}
	if pub.RingDegree > 0 && pub.RingDegree != ringDegree {
		return pub, fmt.Errorf("public input ring_degree=%d does not match selected ring degree %d", pub.RingDegree, ringDegree)
	}
	pub.RingDegree = ringDegree
	return pub, nil
}

// coeffNativeShowingWitness holds the retained literal-packed post-sign
// witness. It carries the signed mu row directly so PRF key material can be
// derived from the key slice of mu by construction.
type coeffNativeShowingWitness struct {
	Sig         []*ring.Poly
	Mu          *ring.Poly
	M           *ring.Poly
	MAttr       *ring.Poly
	K           *ring.Poly
	M1          *ring.Poly
	M2          *ring.Poly
	S           []*ring.Poly
	E           []*ring.Poly
	MuSig       []*ring.Poly
	X0          []*ring.Poly
	X1          *ring.Poly
	R0          []*ring.Poly
	R1          *ring.Poly
	Z           *ring.Poly
	T           *ring.Poly
	Nonce       uint64
	NonceBits   [4]uint64
	PackedNCols int
}

// witnessInputs contains the two phase-specific witness forms accepted by the
// retained credential protocol. Issuance uses M, MAttr, K, S, and E; showing
// uses CoeffNativeShowing. Keeping the two forms in one private pipeline input
// avoids copying large polynomial vectors while the public phase entry points
// still validate that only the appropriate form is present.
type witnessInputs struct {
	M     []*ring.Poly
	MAttr []*ring.Poly
	K     []*ring.Poly
	S     []*ring.Poly
	E     []*ring.Poly

	// CoeffNativeShowing is required for the showing phase and rejected by
	// issuance.
	CoeffNativeShowing *coeffNativeShowingWitness
}

// constraintShape records the retained relation family counts and algebraic
// degrees needed by the masking protocol.
type constraintShape struct {
	ParallelCount  int
	AggregateCount int

	// These are degrees in witness variables, not in X. The retained semantic
	// evaluator constructs Q directly; no placeholder constraint polynomials
	// are materialized.
	ParallelAlgDeg   int
	AggregatedAlgDeg int
}
