package credential

import (
	"fmt"

	"arc-spruce.invalid/artifact/commitment"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// Params captures the public inputs required during issuance.
type Params struct {
	HashRelation         string
	CM                   commitment.Matrix
	AS                   commitment.Matrix
	BPath                string
	Profile              string
	BoundB               int64
	CommitmentBound      int64
	EllM                 int
	KS                   int
	NC                   int
	EllMuSig             int
	EllX0                int
	EllX1                int
	HashInputBound       int64
	SignaturePreimageLen int
	X0Len                int
	TargetDim            int
	RingDegree           int
	RingQ                *ring.Ring
}

// LoadRingWithDegree loads the repository modulus at the retained ring degree.
func LoadRingWithDegree(ringDegree int) (*ring.Ring, error) {
	par, err := ntruartifact.LoadDefaultParams()
	if err != nil {
		return nil, err
	}
	if ringDegree != 1024 {
		return nil, fmt.Errorf("unsupported ring degree %d (required: 1024)", ringDegree)
	}
	if par.N != 1024 {
		return nil, fmt.Errorf("source parameters use ring degree %d; require 1024", par.N)
	}
	return ring.NewRing(1024, []uint64{par.Q})
}
