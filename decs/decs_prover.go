package decs

import (
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"github.com/tuneinsight/lattigo/v4/ring"
	"golang.org/x/crypto/sha3"
)

type Prover struct {
	ringQ   *ring.Ring
	pFormal [][]uint64 // formal input-polynomial coefficients
	mFormal [][]uint64 // formal mask-polynomial coefficients
	// tapes is the flat prover-private tape buffer. It is never serialized
	// wholesale; EvalOpen copies only challenged slices.
	tapes             []byte
	entropy           io.Reader
	commitmentContext CommitmentContext
	leafFramePrefix   []byte
	mt                *merkleTree
	rootHash          []byte
	rFormal           [][]uint64 // formal low-degree response coefficients
	params            Params
	points            []uint64 // explicit evaluation domain points E[i]
	nLeaves           int
	domainIdentity    protocolid.Binding
	hasDomainIdentity bool
}

func newProverWithPreparedPoints(ringQ *ring.Ring, coeffs [][]uint64, params Params, points []uint64) (*Prover, error) {
	if points == nil {
		return nil, fmt.Errorf("decs: formal constructor requires explicit points")
	}
	if err := validateProverParams(params); err != nil {
		return nil, err
	}
	if params.Eta <= 0 {
		return nil, fmt.Errorf("decs: invalid eta (must be > 0)")
	}
	if !IsSupportedTapeBytes(params.TapeBytes) {
		return nil, fmt.Errorf("decs: invalid TapeBytes (supported: %s)", supportedTapeBytesList())
	}
	if ringQ == nil || len(ringQ.Modulus) != 1 {
		return nil, fmt.Errorf("decs: only single-modulus rings are supported (len(Modulus) must be 1)")
	}
	pFormal := normalizeFormalRows(coeffs, ringQ.Modulus[0])
	return &Prover{
		ringQ:   ringQ,
		pFormal: pFormal,
		params:  params,
		points:  points,
		nLeaves: len(points),
	}, nil
}

// CommitPhaseRecorder records opt-in commit phase timings. It is used by
// benchmark/reporting callers only and is not part of the transcript.
type CommitPhaseRecorder interface {
	RecordDuration(label string, d time.Duration)
}

// CommitOptions carries execution controls that do not enter the transcript.
type CommitOptions struct {
	// PhaseRecorder receives bounded stage durations when non-nil.
	PhaseRecorder CommitPhaseRecorder
	// WorkerCount bounds leaf evaluation and Merkle construction. Zero selects
	// one worker; protocol callers pass their validated proof-wide budget.
	WorkerCount int
	// ChunkLeaves enables deterministic dynamic leaf scheduling when positive.
	// Workers keep their scratch buffers while claiming successive chunks, so
	// finer load balancing does not multiply the dominant per-worker allocations.
	// Zero selects equal contiguous ranges.
	ChunkLeaves int
	// Entropy supplies prover-local tape randomness. Nil selects crypto/rand.
	Entropy io.Reader

	// forceScalarFormalEval is available only to package differential tests.
	// Production callers always use the combined evaluator.
	forceScalarFormalEval bool
}

const defaultMaxTapeBufferBytes = 64 << 20

type commitInitOptions struct {
	phaseRecorder         CommitPhaseRecorder
	workerCount           int
	forceScalarFormalEval bool
	chunkLeaves           int
}

type leafHashTargets struct {
	exact *exactMerkleBuilder
}

func newLeafHashTargets(ctx CommitmentContext, nLeaves, hashBytes, workerCount int) (*leafHashTargets, error) {
	exact, err := newExactMerkleBuilder(ctx, nLeaves, hashBytes, workerCount)
	if err != nil {
		return nil, err
	}
	return &leafHashTargets{exact: exact}, nil
}

func (t *leafHashTargets) at(index int) []byte {
	return t.exact.leafHashAt(index)
}

func (t *leafHashTargets) wrapExactLeaf(h sha3.ShakeHash, scratch []byte, index int) []byte {
	return t.exact.wrapLeafHashInto(h, scratch, index)
}

// CommitWithOptions commits using independent per-leaf tapes and the
// canonical version/role/salt context. It returns the full declared-width
// Merkle root and never exposes or derives a master tape seed.
func (pr *Prover) CommitWithOptions(ctx CommitmentContext, opts CommitOptions) ([]byte, error) {
	if pr == nil {
		return nil, fmt.Errorf("decs: nil prover")
	}
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if pr.hasDomainIdentity && pr.domainIdentity != ctx.Identity {
		return nil, fmt.Errorf("decs: prepared domain identity does not match commitment context")
	}
	if _, err := configuredTapeBytes(pr.params); err != nil {
		return nil, err
	}
	if !IsSupportedHashBytes(pr.params.HashBytes) {
		return nil, fmt.Errorf("decs: explicit HashBytes required (got %d)", pr.params.HashBytes)
	}
	internal, err := normalizeCommitOptions(opts)
	if err != nil {
		return nil, err
	}
	pr.commitmentContext = cloneCommitmentContext(ctx)
	pr.entropy = opts.Entropy
	defer func() { pr.entropy = nil }()
	pr.leafFramePrefix, err = leafFramePrefix(pr.commitmentContext)
	if err != nil {
		return nil, err
	}
	pr.mt = nil
	pr.rootHash = nil
	if err := pr.commitInitWithOptions(internal); err != nil {
		pr.ReleaseTapes()
		return nil, err
	}
	return pr.rootHashCopy(), nil
}

func normalizeCommitOptions(opts CommitOptions) (commitInitOptions, error) {
	if opts.WorkerCount < 0 {
		return commitInitOptions{}, fmt.Errorf("decs: worker count must be nonnegative")
	}
	workerCount := opts.WorkerCount
	if workerCount == 0 {
		workerCount = 1
	}
	internal := commitInitOptions{
		phaseRecorder:         opts.PhaseRecorder,
		workerCount:           workerCount,
		forceScalarFormalEval: opts.forceScalarFormalEval,
		chunkLeaves:           opts.ChunkLeaves,
	}
	if opts.ChunkLeaves < 0 || opts.ChunkLeaves > 1<<20 {
		return commitInitOptions{}, fmt.Errorf("decs: invalid chunk leaf count %d", opts.ChunkLeaves)
	}
	return internal, nil
}

func (pr *Prover) commitInitWithOptions(opts commitInitOptions) error {
	N := pr.nLeaves
	hashBytes := pr.params.HashBytes

	if len(pr.mFormal) != pr.params.Eta {
		return fmt.Errorf("decs: formal mask polynomial count mismatch: got=%d want=%d", len(pr.mFormal), pr.params.Eta)
	}

	// 1b) explicit-domain path computes evaluations on demand

	// 1c) build leaf hashes
	evalHashStart := time.Time{}
	if opts.phaseRecorder != nil {
		evalHashStart = time.Now()
	}
	targetStart := time.Time{}
	if opts.phaseRecorder != nil {
		targetStart = time.Now()
	}
	leafTargets, err := newLeafHashTargets(pr.commitmentContext, N, hashBytes, opts.workerCount)
	if err != nil {
		return err
	}
	if opts.phaseRecorder != nil {
		opts.phaseRecorder.RecordDuration("decs.leaf_target_preparation", time.Since(targetStart))
	}
	tapeStart := time.Time{}
	if opts.phaseRecorder != nil {
		tapeStart = time.Now()
	}
	if err := pr.ensureTapes(defaultMaxTapeBufferBytes); err != nil {
		return err
	}
	if opts.phaseRecorder != nil {
		opts.phaseRecorder.RecordDuration("decs.tape_generation", time.Since(tapeStart))
	}
	leafKernelStart := time.Time{}
	if opts.phaseRecorder != nil {
		leafKernelStart = time.Now()
	}
	var commitStats leafCommitStats
	if opts.forceScalarFormalEval {
		pr.commitInitFormalScalarLeafHashes(leafTargets, opts)
		commitStats.backend = scalarLeafCommitBackend()
		commitStats.formalRows = int64(pr.rowCount() + pr.params.Eta)
		commitStats.formalDegree = int64(pr.params.Degree)
	} else {
		commitStats, err = pr.commitInitFormalOptimizedLeafHashes(leafTargets, opts)
		if err != nil {
			return err
		}
	}
	recordLeafCommitEvidence(opts.phaseRecorder, commitStats)
	if opts.phaseRecorder != nil {
		opts.phaseRecorder.RecordDuration("decs.leaf_kernel", time.Since(leafKernelStart))
	}
	evalHashDuration := time.Duration(0)
	if opts.phaseRecorder != nil {
		evalHashDuration = time.Since(evalHashStart)
	}

	// 1d) Merkle tree
	merkleStart := time.Time{}
	if opts.phaseRecorder != nil {
		merkleStart = time.Now()
	}
	pr.mt, err = leafTargets.exact.finishInternal()
	if err != nil {
		return err
	}
	pr.rootHash = pr.mt.rootHashCopy()
	if opts.phaseRecorder != nil {
		opts.phaseRecorder.RecordDuration("decs.eval_hash", evalHashDuration)
		opts.phaseRecorder.RecordDuration("decs.merkle", time.Since(merkleStart))
	}

	return nil
}

func configuredTapeBytes(params Params) (int, error) {
	if !IsSupportedTapeBytes(params.TapeBytes) {
		return 0, fmt.Errorf("decs: invalid TapeBytes=%d (supported: %s)", params.TapeBytes, supportedTapeBytesList())
	}
	return params.TapeBytes, nil
}

func (pr *Prover) ensureTapes(maxBytes int) error {
	tapeBytes, err := configuredTapeBytes(pr.params)
	if err != nil {
		return err
	}
	if pr.nLeaves < 0 || (pr.nLeaves > 0 && tapeBytes > int(^uint(0)>>1)/pr.nLeaves) {
		return fmt.Errorf("decs: private tape buffer size overflows int")
	}
	total := pr.nLeaves * tapeBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTapeBufferBytes
	}
	if total > maxBytes {
		return fmt.Errorf("decs: private tape buffer=%d exceeds configured limit=%d", total, maxBytes)
	}
	if len(pr.tapes) != 0 {
		if len(pr.tapes) != total {
			return fmt.Errorf("decs: private tape buffer width=%d want=%d", len(pr.tapes), total)
		}
		return nil
	}
	pr.tapes = make([]byte, total)
	reader := pr.entropy
	if reader == nil {
		reader = rand.Reader
	}
	if _, err := io.ReadFull(reader, pr.tapes); err != nil {
		for i := range pr.tapes {
			pr.tapes[i] = 0
		}
		pr.tapes = nil
		return fmt.Errorf("decs: sample independent tapes: %w", err)
	}
	return nil
}

func (pr *Prover) tapeAt(index int) []byte {
	tapeBytes := pr.params.TapeBytes
	start := index * tapeBytes
	return pr.tapes[start : start+tapeBytes]
}

// ReleaseTapes zeroes and releases the prover-private tape buffer. Further
// openings fail until a new commitment is created.
func (pr *Prover) ReleaseTapes() {
	if pr == nil {
		return
	}
	for i := range pr.tapes {
		pr.tapes[i] = 0
	}
	pr.tapes = nil
}
