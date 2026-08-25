package piop

import (
	"encoding/binary"
	"fmt"
	"sync"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/decs"
	kf "arc-spruce.invalid/artifact/internal/kfield"
)

// IntGenISISPhase identifies one of the two fixed semantic relations compiled
// by the maintained credential protocol.
type IntGenISISPhase string

const (
	IntGenISISPhaseIssuance IntGenISISPhase = "issuance"
	IntGenISISPhaseShowing  IntGenISISPhase = "showing"

	intGenISISIssuanceLogicalRows = 48
	intGenISISShowingLogicalRows  = 486
)

// IntGenISISProjectionGeometry records the logical-to-physical geometry used
// by the independent retained-profile maxima audit. DQ is relation-derived;
// DDECS remains physical and varies with L and ell.
type IntGenISISProjectionGeometry struct {
	LogicalRows  int `json:"logical_rows"`
	L            int `json:"lvcs_ncols"`
	Ell          int `json:"ell_decs"`
	Theta        int `json:"theta"`
	DQ           int `json:"d_q"`
	DDECS        int `json:"d_decs"`
	Layers       int `json:"witness_layers"`
	MaskMu       int `json:"mask_mu"`
	MaskNu       int `json:"mask_nu"`
	OpeningRows  int `json:"opening_rows"`
	QueryCount   int `json:"query_count"`
	OpeningPCols int `json:"opening_p_cols"`

	vWireElements int
}

func intGenISISLogicalRows(phase IntGenISISPhase) (int, error) {
	switch phase {
	case IntGenISISPhaseIssuance:
		return intGenISISIssuanceLogicalRows, nil
	case IntGenISISPhaseShowing:
		return intGenISISShowingLogicalRows, nil
	default:
		return 0, fmt.Errorf("PIOP: unsupported IntGenISIS phase %q", phase)
	}
}

// intGenISISPhaseGeometry derives the mask, replay, query, and ragged-V
// dimensions used by the canonical encoder.
func intGenISISPhaseGeometry(phase IntGenISISPhase, l, theta, ell int) (IntGenISISProjectionGeometry, error) {
	logicalRows, err := intGenISISLogicalRows(phase)
	if err != nil {
		return IntGenISISProjectionGeometry{}, err
	}
	if l < 32 || theta <= 1 || ell <= 0 {
		return IntGenISISProjectionGeometry{}, fmt.Errorf("PIOP: invalid IntGenISIS geometry L=%d theta=%d ell=%d", l, theta, ell)
	}
	dQ := IntGenISISRelationDegreeBounds().DQ
	shape, err := deriveSmallFieldMaskShape(dQ, l, theta)
	if err != nil {
		return IntGenISISProjectionGeometry{}, err
	}
	layers := ceilDiv(logicalRows, l)
	replayRows := layers * (32 + theta)
	openingRows := replayRows + shape.RowsPerMask
	queryCount := (layers + 1) * theta
	if layers <= 0 || queryCount <= 0 || queryCount >= openingRows {
		return IntGenISISProjectionGeometry{}, fmt.Errorf("PIOP: invalid IntGenISIS query/opening geometry")
	}
	_, vWireElements, err := deriveCanonicalVTargetRowWidths(logicalRows, layers, l, theta, shape.Nu)
	if err != nil {
		return IntGenISISProjectionGeometry{}, err
	}
	return IntGenISISProjectionGeometry{
		LogicalRows:   logicalRows,
		L:             l,
		Ell:           ell,
		Theta:         theta,
		DQ:            dQ,
		DDECS:         l + ell - 1,
		Layers:        layers,
		MaskMu:        shape.Mu,
		MaskNu:        shape.Nu,
		OpeningRows:   openingRows,
		QueryCount:    queryCount,
		OpeningPCols:  openingRows - queryCount,
		vWireElements: vWireElements,
	}, nil
}

// IntGenISISPhaseProjection is an exact deterministic maximum, rather than an
// observed encoding size.
type IntGenISISPhaseProjection struct {
	Geometry          IntGenISISProjectionGeometry `json:"geometry"`
	ProofMaximumBytes int                          `json:"proof_max_bytes"`
}

// IntGenISISSizeProjector caches deterministic public size primitives for the
// catalog's independent maxima/provenance checks. It is safe for concurrent
// projection.
type IntGenISISSizeProjector struct {
	mu            sync.Mutex
	radixBytes    map[int]int
	frontierNodes map[[2]int]int
}

func NewIntGenISISSizeProjector() *IntGenISISSizeProjector {
	return &IntGenISISSizeProjector{
		radixBytes:    make(map[int]int),
		frontierNodes: make(map[[2]int]int),
	}
}

func validateIntGenISISProjectionParameters(params credential.PhaseParameters) error {
	if params.NCols != 32 || params.Rho != 1 || params.EllPrime != 1 || params.CompressedRows != 1 || !params.FixedTranscriptSize {
		return fmt.Errorf("PIOP: projection requires NCols=32, rho=ell_prime=1, one compressed carrier, and fixed transcript size")
	}
	if params.LVCSNCols < params.NCols || params.Ell <= 0 || params.Eta <= 0 || params.Theta <= 1 {
		return fmt.Errorf("PIOP: invalid projection geometry")
	}
	if params.LVCSNCols > int(^uint(0)>>1)-2*params.Ell || params.NLeaves < params.LVCSNCols+2*params.Ell || params.NLeaves >= credential.IntGenISISSharedModulusQ {
		return fmt.Errorf("PIOP: projection domain does not satisfy L+2ell <= N < q")
	}
	if _, ok := kf.LookupSmallWoodFieldProfile(credential.IntGenISISSharedModulusQ, params.Theta); !ok {
		return fmt.Errorf("PIOP: no maintained extension field for theta=%d", params.Theta)
	}
	for name, bits := range map[string]int{
		"DECSHashBits":    params.DECSHashBits,
		"DECSTapeBits":    params.DECSTapeBits,
		"FSCollisionBits": params.FSCollisionBits,
		"FSOutputBits":    params.FSOutputBits,
		"SaltBits":        params.SaltBits,
	} {
		if bits <= 0 || bits%8 != 0 {
			return fmt.Errorf("PIOP: projection %s=%d must be positive and byte-aligned", name, bits)
		}
	}
	if params.FSOutputBits != params.FSCollisionBits || params.FSOutputBits != params.DECSHashBits {
		return fmt.Errorf("PIOP: projection requires FSOutputBits == FSCollisionBits == DECSHashBits")
	}
	if !decs.IsSupportedHashBytes(params.DECSHashBits/8) || !decs.IsSupportedTapeBytes(params.DECSTapeBits/8) ||
		params.SaltBits/8 < decs.MinSaltBytes || params.SaltBits/8 > decs.MaxSaltBytes {
		return fmt.Errorf("PIOP: projection cryptographic widths are unsupported")
	}
	return nil
}

// ProjectPhaseMaximum applies the strict codec's radix-q packing, ragged V
// rows, Q constant omission, and worst-case positional Merkle frontier.
func (p *IntGenISISSizeProjector) ProjectPhaseMaximum(phase IntGenISISPhase, params credential.PhaseParameters) (IntGenISISPhaseProjection, error) {
	if p == nil {
		return IntGenISISPhaseProjection{}, fmt.Errorf("PIOP: nil IntGenISIS size projector")
	}
	if err := validateIntGenISISProjectionParameters(params); err != nil {
		return IntGenISISPhaseProjection{}, err
	}
	geometry, err := intGenISISPhaseGeometry(phase, params.LVCSNCols, params.Theta, params.Ell)
	if err != nil {
		return IntGenISISPhaseProjection{}, err
	}
	fixedGeometry := &canonicalProofGeometry{
		q:              credential.IntGenISISSharedModulusQ,
		rRows:          params.Eta,
		rCols:          geometry.DDECS + 1,
		qRows:          geometry.Theta,
		qWireCols:      geometry.DQ,
		vWireElements:  geometry.vWireElements,
		barRows:        geometry.QueryCount,
		barCols:        geometry.Ell,
		openingEntries: geometry.Ell,
		openingPCols:   geometry.OpeningPCols,
		tapeBytes:      params.DECSTapeBits / 8,
	}
	fixedBytes, err := canonicalProofFixedPayloadBytes(fixedGeometry)
	if err != nil {
		return IntGenISISPhaseProjection{}, err
	}
	frontierNodes, err := p.frontierNodeCount(params.NLeaves, params.Ell)
	if err != nil {
		return IntGenISISPhaseProjection{}, err
	}
	kind := canonicalProofIssuance
	if phase == IntGenISISPhaseShowing {
		kind = canonicalProofShowing
	}
	header, err := canonicalProofMagicForKind(kind)
	if err != nil {
		return IntGenISISPhaseProjection{}, err
	}
	hashBytes := params.DECSHashBits / 8
	maximum := len(header) + hashBytes + params.SaltBits/8 + 4*binary.MaxVarintLen64 + fixedBytes + frontierNodes*hashBytes
	if maximum <= 0 || maximum > canonicalProofMaxBytes {
		return IntGenISISPhaseProjection{}, fmt.Errorf("PIOP: projected canonical proof maximum=%d exceeds codec limit", maximum)
	}
	return IntGenISISPhaseProjection{Geometry: geometry, ProofMaximumBytes: maximum}, nil
}

func (p *IntGenISISSizeProjector) frontierNodeCount(nLeaves, ell int) (int, error) {
	key := [2]int{nLeaves, ell}
	p.mu.Lock()
	defer p.mu.Unlock()
	if value, ok := p.frontierNodes[key]; ok {
		return value, nil
	}
	value, err := decs.MerkleFrontierWorstCaseNodes(nLeaves, ell)
	if err != nil {
		return 0, err
	}
	p.frontierNodes[key] = value
	return value, nil
}

// ProjectPresentationMaximum delegates the outer envelope accounting to the
// credential codec that owns its magic and packed-tag format.
func (p *IntGenISISSizeProjector) ProjectPresentationMaximum(showingProofBytes int, prfProfile string) (int, error) {
	if p == nil {
		return 0, fmt.Errorf("PIOP: nil IntGenISIS size projector")
	}
	return credential.IntGenISISPresentationMaximumBytes(showingProofBytes, prfProfile)
}
