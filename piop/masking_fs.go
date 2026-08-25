package piop

import (
	"bytes"
	"fmt"

	decs "arc-spruce.invalid/artifact/decs"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	kf "arc-spruce.invalid/artifact/internal/kfield"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// deriveMaskDegree computes the sole retained masking/Q cap from the compiled
// relation and the PIOP evaluation geometry.  Physical LVCS/DECS opening
// geometry is deliberately absent from this calculation.
func deriveMaskDegree(ringQ *ring.Ring, opts proofConfig, parallelAlgDeg, aggregateAlgDeg int, omega []uint64) (int, error) {
	parallelDeg := parallelAlgDeg
	aggregateDeg := aggregateAlgDeg
	if parallelDeg <= 0 {
		return 0, fmt.Errorf("invalid retained parallel algebraic degree %d", parallelDeg)
	}
	if aggregateDeg <= 0 {
		return 0, fmt.Errorf("invalid retained aggregate algebraic degree %d", aggregateDeg)
	}
	if len(omega) == 0 {
		return 0, fmt.Errorf("empty omega")
	}
	if opts.NCols <= 0 || len(omega) != opts.NCols {
		return 0, fmt.Errorf("relation support size=%d want ncols=%d", len(omega), opts.NCols)
	}
	if opts.EllPrime <= 0 {
		return 0, fmt.Errorf("invalid retained PIOP evaluation count %d", opts.EllPrime)
	}
	if ringQ == nil {
		return 0, fmt.Errorf("nil ring")
	}
	bounds, err := computeRelationDegreeBounds(parallelDeg, aggregateDeg, len(omega), opts.EllPrime)
	if err != nil {
		return 0, err
	}
	canonical := IntGenISISRelationDegreeBounds()
	if bounds != canonical {
		return 0, fmt.Errorf(
			"compiled relation degree ledger=%+v want canonical ledger=%+v", bounds, canonical,
		)
	}
	return bounds.DQ, nil
}

// maskingFSInput carries the data needed for the masking/Merkle/Fiat-Shamir stage.
type maskingFSInput struct {
	RingQ *ring.Ring
	Opts  proofConfig
	Omega []uint64
	// OmegaWitness is the witness packing domain Ω_s.
	OmegaWitness []uint64
	DomainPoints []uint64
	RootHash     []byte
	// Salt is the proof-global salt sampled before the main commitment.
	Salt                     []byte
	PK                       *lvcs.ProverKey
	OracleLayout             lvcs.OracleLayout
	rowLayout                rowLayout
	ParallelConstraintCount  int
	AggregateConstraintCount int
	PRFTagPublic             []int64
	HashRelation             string
	RowInputs                []lvcs.RowInput
	MaskRowOffset            int
	MaskRowCount             int
	pcsGeometry              pcsGeometry
	MaskDegreeBound          int
	NCols                    int // witness packing width s
	PCSNCols                 int // committed PCS/LVCS row width
	DecsParams               decs.Params
	PublicStatementBytes     []byte // complete canonical public labels for retained
	SmallFieldOmegaS1        []uint64
	SmallFieldMuInv          []uint64
	SmallFieldK              *kf.Field
	// SemanticKConstraintFactory rebuilds the same relation evaluator used by
	// the verifier once round-2 public challenges/metadata are available.
	SemanticKConstraintFactory semanticKRelationFactory
}

// runMaskingFS executes the masking, commitment, Fiat-Shamir, and opening
// stages from explicit row and constraint inputs.
func runMaskingFS(in maskingFSInput) (*Proof, error) {
	o := in.Opts
	if in.RingQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if o.Theta <= 1 {
		return nil, fmt.Errorf("retained masking requires theta>1, got %d", o.Theta)
	}
	if in.SmallFieldK == nil {
		return nil, fmt.Errorf("retained masking requires an extension field")
	}
	if in.PK == nil || in.PK.DecsProver == nil {
		return nil, fmt.Errorf("masking stage requires a retained LVCS prover")
	}
	defer in.PK.DecsProver.ReleaseTapes()
	mainCtx, err := newMainCommitmentContext(o, in.Salt)
	if err != nil {
		return nil, err
	}
	if err := validateProverCommitmentContext(in.PK.Context, mainCtx); err != nil {
		return nil, err
	}
	if len(in.RootHash) == 0 || !bytes.Equal(in.RootHash, in.PK.RootHash) {
		return nil, fmt.Errorf("RunMaskingFS full root does not match retained prover")
	}
	args := maskFSArgs{
		ringQ:                      in.RingQ,
		omega:                      in.Omega,
		domainPoints:               in.DomainPoints,
		q:                          in.RingQ.Modulus[0],
		rho:                        o.Rho,
		ell:                        o.Ell,
		ellPrime:                   o.EllPrime,
		opts:                       o,
		ncols:                      in.PCSNCols,
		witnessNCols:               in.NCols,
		rootHash:                   append([]byte(nil), in.RootHash...),
		salt:                       append([]byte(nil), in.Salt...),
		PK:                         in.PK,
		parallelConstraintCount:    in.ParallelConstraintCount,
		aggregateConstraintCount:   in.AggregateConstraintCount,
		prfTagPublic:               append([]int64(nil), in.PRFTagPublic...),
		hashRelation:               in.HashRelation,
		maskDegreeBound:            in.MaskDegreeBound,
		pcsGeometry:                in.pcsGeometry,
		rowInputs:                  in.RowInputs,
		rowLayout:                  in.rowLayout,
		maskRowOffset:              in.MaskRowOffset,
		maskRowCount:               in.MaskRowCount,
		decsParams:                 in.DecsParams,
		ncolsOverride:              in.NCols,
		publicStatementBytes:       append([]byte(nil), in.PublicStatementBytes...),
		semanticKConstraintFactory: in.SemanticKConstraintFactory,
	}
	if args.witnessNCols <= 0 {
		return nil, fmt.Errorf("invalid retained witness column count %d", args.witnessNCols)
	}
	lvcsNCols := in.PCSNCols
	if lvcsNCols <= 0 {
		return nil, fmt.Errorf("invalid retained PCS column count %d", lvcsNCols)
	}
	if lvcsNCols != o.LVCSNCols {
		return nil, fmt.Errorf("PCS column count=%d want profile-bound %d", lvcsNCols, o.LVCSNCols)
	}
	if lvcsNCols < args.witnessNCols {
		return nil, fmt.Errorf("invalid lvcs ncols=%d (must be >= witness ncols=%d)", lvcsNCols, args.witnessNCols)
	}
	args.ncols = lvcsNCols
	args.ncolsOverride = lvcsNCols
	if len(in.OmegaWitness) != args.witnessNCols {
		return nil, fmt.Errorf("omega witness len=%d != witness ncols=%d", len(in.OmegaWitness), args.witnessNCols)
	}
	args.omegaWitness = append([]uint64(nil), in.OmegaWitness...)
	args.smallFieldK = in.SmallFieldK
	args.smallFieldOmegaS1 = kf.Elem{Limb: append([]uint64(nil), in.SmallFieldOmegaS1...)}
	args.smallFieldMuInv = kf.Elem{Limb: append([]uint64(nil), in.SmallFieldMuInv...)}
	if in.OracleLayout == (lvcs.OracleLayout{}) {
		return nil, fmt.Errorf("missing oracle layout for retained extension-field proof")
	}
	if in.OracleLayout != in.PK.OracleLayout() {
		return nil, fmt.Errorf("oracle layout does not match the committed layout")
	}
	oracleResp, err := lvcs.EvalOracle(in.RingQ, in.PK, in.Omega)
	if err != nil {
		return nil, fmt.Errorf("eval oracle rows on omega: %w", err)
	}
	totalRows := len(in.RowInputs)
	if totalRows <= 0 {
		return nil, fmt.Errorf("missing row inputs")
	}
	args.rows = make([][]uint64, totalRows)
	for i := 0; i < in.OracleLayout.Witness.Count; i++ {
		rowIdx := in.OracleLayout.Witness.Offset + i
		if rowIdx < 0 || rowIdx >= totalRows {
			return nil, fmt.Errorf("invalid witness row index %d (total=%d)", rowIdx, totalRows)
		}
		args.rows[rowIdx] = append([]uint64(nil), oracleResp.Witness[i]...)
	}
	for i := 0; i < in.OracleLayout.Mask.Count; i++ {
		rowIdx := in.OracleLayout.Mask.Offset + i
		if rowIdx < 0 || rowIdx >= totalRows {
			return nil, fmt.Errorf("invalid mask row index %d (total=%d)", rowIdx, totalRows)
		}
		args.rows[rowIdx] = append([]uint64(nil), oracleResp.Mask[i]...)
	}
	for i := 0; i < totalRows; i++ {
		if len(args.rows[i]) == 0 {
			return nil, fmt.Errorf("missing oracle evaluation row %d", i)
		}
	}
	args.omega = in.Omega
	out, err := runMaskFS(args)
	if err != nil {
		return nil, err
	}
	return out.proof, nil
}
