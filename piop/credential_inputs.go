package piop

import (
	"arc-spruce.invalid/artifact/credential"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// IssuanceStatement is the public input of the retained source-only issuance
// relation. It cannot carry showing-only tag or signature fields.
type IssuanceStatement struct {
	Commitment       []*ring.Poly
	MessageMatrix    [][]*ring.Poly
	RandomnessMatrix [][]*ring.Poly
	CommitmentBound  int64
	HashInputBound   int64
	X0Length         int
	RingDegree       int
	HashRelation     string
	ProfileBinding   credential.ProfileTranscriptBinding
}

// IssuanceWitness is the private input of the retained source-only issuance
// relation.
type IssuanceWitness struct {
	Message    []*ring.Poly
	Attributes []*ring.Poly
	PRFKey     []*ring.Poly
	Randomness []*ring.Poly
	Error      []*ring.Poly
}

// ShowingStatement is the public input of the retained showing relation. It
// cannot carry issuance-only commitment fields.
type ShowingStatement struct {
	SignatureMatrix  [][]*ring.Poly
	HashMatrix       []*ring.Poly
	MessageMatrix    [][]*ring.Poly
	RandomnessMatrix [][]*ring.Poly
	Tag              []int64
	CommitmentBound  int64
	HashInputBound   int64
	X0Length         int
	SignatureBound   int64
	RingDegree       int
	HashRelation     string
	ProfileBinding   credential.ProfileTranscriptBinding
}

// ShowingWitness is the private input of one retained presentation. The nonce
// is a four-bit hidden witness and never enters the public statement.
type ShowingWitness struct {
	Signature    []*ring.Poly
	Mu           *ring.Poly
	Message      *ring.Poly
	Attributes   *ring.Poly
	PRFKey       *ring.Poly
	MessagePart1 *ring.Poly
	MessagePart2 *ring.Poly
	Randomness   []*ring.Poly
	Error        []*ring.Poly
	HashMu       []*ring.Poly
	HashX0       []*ring.Poly
	HashX1       *ring.Poly
	AuxiliaryR0  []*ring.Poly
	AuxiliaryR1  *ring.Poly
	AuxiliaryZ   *ring.Poly
	Target       *ring.Poly
	Nonce        uint64
	NonceBits    [4]uint64
	PackedNCols  int
}

func (statement IssuanceStatement) publicInputs() publicInputs {
	return publicInputs{
		Com: statement.Commitment, CM: statement.MessageMatrix, AS: statement.RandomnessMatrix,
		BoundB: statement.CommitmentBound, HashInputBound: statement.HashInputBound,
		X0Len: statement.X0Length, RingDegree: statement.RingDegree,
		HashRelation: statement.HashRelation, IntGenISIS: true, ProfileBinding: statement.ProfileBinding,
	}
}

func (witness IssuanceWitness) witnessInputs() witnessInputs {
	return witnessInputs{
		M: witness.Message, MAttr: witness.Attributes, K: witness.PRFKey,
		S: witness.Randomness, E: witness.Error,
	}
}

func (statement ShowingStatement) publicInputs() publicInputs {
	return publicInputs{
		A: statement.SignatureMatrix, B: statement.HashMatrix,
		CM: statement.MessageMatrix, AS: statement.RandomnessMatrix,
		Tag:    statement.Tag,
		BoundB: statement.CommitmentBound, HashInputBound: statement.HashInputBound,
		X0Len: statement.X0Length, SignatureBound: statement.SignatureBound,
		RingDegree: statement.RingDegree, HashRelation: statement.HashRelation,
		IntGenISIS: true, ProfileBinding: statement.ProfileBinding,
	}
}

func (witness ShowingWitness) witnessInputs() witnessInputs {
	native := &coeffNativeShowingWitness{
		Sig: witness.Signature, Mu: witness.Mu, M: witness.Message, MAttr: witness.Attributes,
		K: witness.PRFKey, M1: witness.MessagePart1, M2: witness.MessagePart2,
		S: witness.Randomness, E: witness.Error, MuSig: witness.HashMu,
		X0: witness.HashX0, X1: witness.HashX1, R0: witness.AuxiliaryR0,
		R1: witness.AuxiliaryR1, Z: witness.AuxiliaryZ, T: witness.Target,
		Nonce: witness.Nonce, NonceBits: witness.NonceBits, PackedNCols: witness.PackedNCols,
	}
	return witnessInputs{CoeffNativeShowing: native}
}
