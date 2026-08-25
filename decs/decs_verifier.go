package decs

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// Verifier holds DECS verification parameters.
type Verifier struct {
	ringQ   *ring.Ring
	r       int
	params  Params
	points  []uint64 // explicit evaluation domain points E[i]
	nLeaves int
	context CommitmentContext
}

func newVerifierWithPreparedPoints(ringQ *ring.Ring, r int, params Params, points []uint64, ctx CommitmentContext) (*Verifier, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if _, err := configuredTapeBytes(params); err != nil {
		return nil, err
	}
	if !IsSupportedHashBytes(params.HashBytes) {
		return nil, fmt.Errorf("decs: verification requires explicit HashBytes (got %d)", params.HashBytes)
	}
	if points == nil {
		return nil, fmt.Errorf("decs: explicit points are required")
	}
	if params.Eta <= 0 {
		return nil, fmt.Errorf("decs: invalid eta (must be > 0)")
	}
	if ringQ == nil || len(ringQ.Modulus) != 1 {
		return nil, fmt.Errorf("decs: only single-modulus rings are supported (len(Modulus) must be 1)")
	}
	return &Verifier{
		ringQ: ringQ, r: r, params: params,
		points: points, nLeaves: len(points),
		context: cloneCommitmentContext(ctx),
	}, nil
}

func openingPRequiresReconstruction(open *DECSOpening) bool {
	return open != nil && len(open.POmitCols) > 0 && open.PEncoding == ResidueEncodingOmitColumns
}

func openingMRequiresReconstruction(open *DECSOpening) bool {
	return open != nil && len(open.MOmitCols) > 0 && open.MEncoding == ResidueEncodingOmitColumns
}
