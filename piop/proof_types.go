package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	decs "arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

type rowLayout struct {
	RingDegree int
	SigCount   int
	// IntGenISISPreSign records the committed-message pre-sign witness row
	// inventory. The rows are raw ring-polynomial witnesses in the order
	// M || s || e; no r0/r1/challenge rows are present.
	IntGenISISPreSign *intGenISISPreSignRowLayout
	// IntGenISISShowing records the committed-message showing witness inventory.
	// The rows are raw ring-polynomial witnesses before PRF auxiliary rows.
	IntGenISISShowing *intGenISISShowingRowLayout
	// HasExplicitBaseIdx and X0Len are transcript fields. Reserved layout fields
	// are represented as literal zero values by the canonical binding adapter.
	HasExplicitBaseIdx bool
	X0Len              int
}

// Proof captures the transcript material emitted by the prover following the
// nine-round SmallWood–ARK flow.
type Proof struct {
	ProfileID      credential.ProfileID `json:"profile_id"`
	ManifestDigest string               `json:"manifest_digest"`
	Phase          protocolid.Phase     `json:"phase"`
	RelationID     string               `json:"relation_id"`
	LayoutID       string               `json:"layout_id"`
	RootHash       []byte               `json:"root_hash,omitempty"`
	RingDegree     int
	HashRelation   string
	// FSOutputBits records the manifest-selected actual digest width used in
	// all four Fiat--Shamir rounds. It is omitted from the compact canonical
	// wire and reconstructed from trusted context.
	FSOutputBits        int `json:"fs_output_bits,omitempty"`
	FixedTranscriptSize bool
	Salt                []byte
	Ctr                 [4]uint64
	Digests             [4][]byte
	Lambda              int
	Kappa               [4]int
	Theta               int
	Tail                []int
	VTargets            [][]uint64
	VTargetsBits        []byte
	VTargetsRows        int
	VTargetsCols        int
	VTargetsBitWidth    uint8
	SmallField          *smallFieldLVCSProof
	BarSets             [][]uint64
	BarSetsBits         []byte
	BarSetsRows         int
	BarSetsCols         int
	BarSetsBitWidth     uint8
	CoeffMatrix         [][]uint64
	KPoint              [][]uint64
	GammaPrimeK         [][][]kScalar
	GammaAggK           [][]kScalar
	R                   [][]uint64
	// QPayload is the sole retained Q representation. Its constant coefficient
	// is reconstructed from the support-sum identity by the canonical codec.
	QPayload         [][]uint64
	QPayloadBits     []byte
	QPayloadRows     int
	QPayloadCols     int
	QPayloadBitWidth uint8
	QDegreeBound     int
	rowLayout        rowLayout
	MaskRowOffset    int
	MaskRowCount     int
	// RowDegreeBound records the DECS/LVCS degree used for the committed row
	// oracle. This can exceed the Q/mask degree bound when explicit-domain row
	// interpolation over LVCSNCols imposes a larger floor.
	RowDegreeBound  int
	MaskDegreeBound int

	pcsGeometry   pcsGeometry
	PCSOpening    *decs.DECSOpening
	NColsUsed     int
	PCSNColsUsed  int
	LVCSNColsUsed int
	domainMode    domainMode
	NLeavesUsed   int
}

type fsRoundResult struct {
	Seed []byte
	RNG  *fsRNG
}

func fsRound(fs *fsTranscript, proof *Proof, round int, purpose protocolid.Purpose, material ...[]byte) (fsRoundResult, error) {
	if fs == nil {
		return fsRoundResult{}, fmt.Errorf("nil Fiat-Shamir state")
	}
	if proof == nil {
		return fsRoundResult{}, fmt.Errorf("nil proof")
	}
	binding, err := proof.protocolBinding()
	if err != nil {
		return fsRoundResult{}, err
	}
	h, ctr, err := fs.grindAndDerive(round, material)
	if err != nil {
		return fsRoundResult{}, err
	}
	proof.Ctr[round] = ctr
	proof.Digests[round] = append([]byte(nil), h...)
	rng, err := newFSRNGForBinding(binding, purpose, h)
	if err != nil {
		return fsRoundResult{}, err
	}
	return fsRoundResult{Seed: append([]byte(nil), h...), RNG: rng}, nil
}

func (p *Proof) setBarSets(mat [][]uint64) {
	if len(mat) == 0 {
		p.BarSets = nil
		p.BarSetsBits = nil
		p.BarSetsRows = 0
		p.BarSetsCols = 0
		p.BarSetsBitWidth = 0
		return
	}
	setCanonicalProofBarSets20(p, mat)
}

func (p *Proof) setQPayload(mat [][]uint64) {
	if len(mat) == 0 {
		p.QPayload = nil
		p.QPayloadBits = nil
		p.QPayloadRows = 0
		p.QPayloadCols = 0
		p.QPayloadBitWidth = 0
		return
	}
	setCanonicalProofQPayload20(p, mat)
}

func (p *Proof) QPayloadMatrix() [][]uint64 {
	if len(p.QPayload) > 0 {
		return p.QPayload
	}
	if len(p.QPayloadBits) == 0 {
		return nil
	}
	mat, rows, cols, width, err := decs.UnpackUintMatrix(p.QPayloadBits)
	if err != nil {
		return nil
	}
	p.QPayload = mat
	p.QPayloadRows = rows
	p.QPayloadCols = cols
	p.QPayloadBitWidth = uint8(width)
	return mat
}

func (p *Proof) ensureBarSetsPacked() {
	if len(p.BarSetsBits) == 0 && len(p.BarSets) > 0 {
		p.setBarSets(p.BarSets)
	}
}

func (p *Proof) BarSetsMatrix() [][]uint64 {
	if len(p.BarSets) > 0 {
		return p.BarSets
	}
	if len(p.BarSetsBits) == 0 {
		return nil
	}
	mat, rows, cols, width, err := decs.UnpackUintMatrix(p.BarSetsBits)
	if err != nil {
		return nil
	}
	p.BarSets = mat
	p.BarSetsRows = rows
	p.BarSetsCols = cols
	p.BarSetsBitWidth = uint8(width)
	return mat
}

// soundnessBudget captures the four Eq. (8) error components together with the
// theorem-level ROM aggregation from Theorem 9 and the Eq. (10) size counters.
