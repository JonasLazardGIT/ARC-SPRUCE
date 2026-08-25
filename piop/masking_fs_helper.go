package piop

import (
	"fmt"

	decs "arc-spruce.invalid/artifact/decs"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/packedwidth"
	"arc-spruce.invalid/artifact/internal/protocolid"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func packProofDECSOpening(open *decs.DECSOpening, opts proofConfig, q uint64) error {
	if open == nil {
		return fmt.Errorf("cannot pack a nil DECS opening")
	}
	if !opts.FixedTranscriptSize {
		return fmt.Errorf("retained profile requires fixed transcript size")
	}
	width := packedwidth.ExactForMax(0)
	if q > 0 {
		width = packedwidth.ExactForMax(q - 1)
	}
	return decs.PackOpening(open, decs.OpeningPackOptions{
		NLeaves:       opts.NLeaves,
		FieldBitWidth: uint8(width),
	})
}

// maskFSArgs carries all inputs needed to run the masking/Merkle/Fiat-Shamir loop.
type maskFSArgs struct {
	ringQ *ring.Ring
	omega []uint64
	// omegaWitness is the witness packing domain Ω_s.
	omegaWitness []uint64
	// domainPoints is the explicit DECS evaluation domain.
	domainPoints []uint64
	q            uint64
	rho          int
	ell          int
	ellPrime     int
	opts         proofConfig
	ncols        int
	witnessNCols int
	pcsGeometry  pcsGeometry
	rootHash     []byte

	// Retained extension-field parameters.
	smallFieldK       *kf.Field
	smallFieldOmegaS1 kf.Elem
	smallFieldMuInv   kf.Elem

	PK                       *lvcs.ProverKey
	parallelConstraintCount  int
	aggregateConstraintCount int
	prfTagPublic             []int64
	hashRelation             string

	// Mask configuration
	maskDegreeBound int

	// Rows/layout
	rows          [][]uint64
	rowInputs     []lvcs.RowInput
	maskRowOffset int
	maskRowCount  int
	rowLayout     rowLayout
	decsParams    decs.Params

	publicStatementBytes       []byte
	semanticKConstraintFactory semanticKRelationFactory

	// Optional ncols override (head length) for theta>1
	ncolsOverride int

	// Proof-global salt shared by every retained commitment in this proof.
	salt []byte
}

// maskFSOutput captures the artifacts produced by the masking/Fiat-Shamir loop.
type maskFSOutput struct {
	proof       *Proof
	coeffMatrix [][]uint64
}

type maskFSInitialization struct {
	args         maskFSArgs
	opts         proofConfig
	ringQ        *ring.Ring
	q            uint64
	rootBytes    []byte
	fs           *fsTranscript
	proof        *Proof
	domainPoints []uint64
}

// prepareMaskFS validates widths, identities, domains, and commitment context
// before the first Fiat--Shamir challenge is derived.
func prepareMaskFS(args maskFSArgs) (maskFSInitialization, error) {
	if args.ringQ == nil {
		return maskFSInitialization{}, fmt.Errorf("nil ring")
	}
	if args.PK == nil {
		return maskFSInitialization{}, fmt.Errorf("nil prover key")
	}
	opts := args.opts
	if _, err := opts.protocolBinding(); err != nil {
		return maskFSInitialization{}, err
	}
	args.opts = opts
	fsOutputBits, err := resolveFSOutputBits(opts)
	if err != nil {
		return maskFSInitialization{}, err
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return maskFSInitialization{}, err
	}
	if err := validateProtocolWidths(opts); err != nil {
		return maskFSInitialization{}, err
	}
	ringQ, q := args.ringQ, args.q
	if q == 0 {
		q = ringQ.Modulus[0]
	}
	rootBytes := append([]byte(nil), args.rootHash...)
	if len(rootBytes) == 0 || !decs.IsSupportedHashBytes(len(rootBytes)) {
		return maskFSInitialization{}, fmt.Errorf("missing or invalid full retained root")
	}
	salt := append([]byte(nil), args.salt...)
	if len(salt) != fsSaltBytesForOpts(opts) {
		return maskFSInitialization{}, fmt.Errorf("proof-global salt width=%d want=%d", len(salt), fsSaltBytesForOpts(opts))
	}
	mainContext, err := newMainCommitmentContext(opts, salt)
	if err != nil {
		return maskFSInitialization{}, err
	}
	if err := validateProverCommitmentContext(args.PK.Context, mainContext); err != nil {
		return maskFSInitialization{}, err
	}
	fs, err := newFSForOpts(opts, salt, args.rowLayout)
	if err != nil {
		return maskFSInitialization{}, fmt.Errorf("Fiat-Shamir policy: %w", err)
	}
	fs.setPhaseRecorder(opts.PhaseRecorder, phasePrefixForRowLayout(args.rowLayout))
	proofFSOutputBits := fsOutputBits
	proof := &Proof{
		ProfileID: opts.ProfileID, ManifestDigest: opts.ManifestDigest,
		Phase: opts.Phase, RelationID: opts.RelationID, LayoutID: opts.LayoutID, RootHash: rootBytes,
		RingDegree: int(ringQ.N), HashRelation: args.hashRelation, Salt: salt, Lambda: opts.Lambda,
		FSOutputBits: proofFSOutputBits, Theta: opts.Theta, Kappa: opts.Kappa, rowLayout: args.rowLayout,
		MaskRowOffset: args.maskRowOffset, MaskRowCount: args.maskRowCount, RowDegreeBound: args.decsParams.Degree,
		MaskDegreeBound: args.maskDegreeBound, NColsUsed: args.witnessNCols, PCSNColsUsed: args.ncols,
		LVCSNColsUsed: args.ncols, pcsGeometry: args.pcsGeometry,
		FixedTranscriptSize: opts.FixedTranscriptSize,
	}
	if !proofUsesPaperQPayloadOnly(proof) {
		return maskFSInitialization{}, fmt.Errorf("retained proof requires compact Q payload")
	}
	if opts.Theta <= 1 || opts.Rho != 1 || opts.EllPrime != 1 {
		return maskFSInitialization{}, fmt.Errorf("retained proof requires theta>1, rho=1, ell_prime=1 (got theta=%d rho=%d ell_prime=%d)", opts.Theta, opts.Rho, opts.EllPrime)
	}
	if proof.pcsGeometry.Kind != pcsGeometryKindSmallFieldMatrix {
		return maskFSInitialization{}, fmt.Errorf("retained proof requires %s geometry", pcsGeometryKindSmallFieldMatrix)
	}
	if source := proof.pcsGeometry.SmallFieldSource; source != pcsGeometrySmallFieldSourceLiteralRows {
		return maskFSInitialization{}, fmt.Errorf("retained proof requires small-field source %q, got %q", pcsGeometrySmallFieldSourceLiteralRows, source)
	}
	if proof.rowLayout.RingDegree != int(ringQ.N) {
		return maskFSInitialization{}, fmt.Errorf("retained row-layout ring degree=%d want=%d", proof.rowLayout.RingDegree, ringQ.N)
	}
	if len(args.domainPoints) == 0 {
		return maskFSInitialization{}, fmt.Errorf("explicit-domain mode requires non-empty domain points")
	}
	proof.domainMode = domainModeExplicit
	proof.NLeavesUsed = len(args.domainPoints)
	return maskFSInitialization{
		args: args, opts: opts, ringQ: ringQ, q: q,
		rootBytes: rootBytes, fs: fs, proof: proof, domainPoints: args.domainPoints,
	}, nil
}

func deriveMaskFSRound1(args maskFSArgs, opts proofConfig, proof *Proof, fs *fsTranscript, root []byte, q uint64) ([]byte, error) {
	material := [][]byte{root}
	if len(args.publicStatementBytes) == 0 {
		return nil, fmt.Errorf("missing canonical public statement")
	}
	material = append(material, args.publicStatementBytes)
	round, err := fsRound(fs, proof, 0, protocolid.PurposeGamma, material...)
	if err != nil {
		return nil, fmt.Errorf("derive Fiat-Shamir round 1: %w", err)
	}
	gamma, err := sampleFSMatrix(opts.Eta, len(args.rowInputs), q, round.RNG)
	if err != nil {
		return nil, fmt.Errorf("expand Fiat-Shamir round 1: %w", err)
	}
	formalR, err := args.PK.DecsProver.BuildResponsePolynomials(gamma)
	if err != nil {
		return nil, fmt.Errorf("construct DECS response polynomials: %w", err)
	}
	proof.R = canonicalPadMatrixRows(formalR, args.decsParams.Degree+1)
	if err := decs.ValidateFormalRowsDegree(formalR, args.decsParams.Degree, q); err != nil {
		return nil, fmt.Errorf("deg-check R failed: %w", err)
	}
	return bytesFromUint64Matrix(proof.R), nil
}

type maskFSRound2Result struct {
	GammaPrimeK  [][][]kScalar
	GammaAggK    [][]kScalar
	SemanticSeed []byte
}

func deriveMaskFSRound2(args *maskFSArgs, proof *Proof, fs *fsTranscript, rTranscript []byte, q uint64) (maskFSRound2Result, error) {
	var result maskFSRound2Result
	totalParallel, totalAggregate := args.parallelConstraintCount, args.aggregateConstraintCount
	transcript := [][]byte{rTranscript}
	profileBytes, err := smallFieldProfileTranscriptBytes(q, proof.Theta)
	if err != nil {
		return result, err
	}
	transcript = append(transcript, profileBytes)
	round, err := fsRound(fs, proof, 1, protocolid.PurposeParallelChallenge, transcript...)
	if err != nil {
		return result, fmt.Errorf("derive Fiat-Shamir round 2: %w", err)
	}
	result.SemanticSeed = append([]byte(nil), round.Seed...)
	binding, err := proof.protocolBinding()
	if err != nil {
		return result, err
	}
	aggregateRNG, err := newFSRNGForBinding(binding, protocolid.PurposeAggregateChallenge, round.Seed, []byte{1})
	if err != nil {
		return result, err
	}
	result.GammaPrimeK, err = sampleFSPolyTensorK(args.rho, totalParallel, args.witnessNCols, proof.Theta, q, round.RNG)
	if err != nil {
		return result, fmt.Errorf("expand Fiat-Shamir parallel challenges: %w", err)
	}
	result.GammaAggK, err = sampleFSVectorK(args.rho, totalAggregate, proof.Theta, q, aggregateRNG)
	if err != nil {
		return result, fmt.Errorf("expand Fiat-Shamir aggregate challenges: %w", err)
	}
	proof.GammaPrimeK, proof.GammaAggK = copyKTensor3(result.GammaPrimeK), copyKMatrix(result.GammaAggK)
	return result, nil
}

// runMaskFS executes the masking/Merkle/Fiat-Shamir round 1 path and prepares the proof header.
// Round methods deliberately preserve canonical transcript and entropy order.
