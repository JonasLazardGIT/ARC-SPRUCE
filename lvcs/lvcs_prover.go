package lvcs

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"time"

	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/modarith"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// Opening contains the DECS authentication data for one LVCS opening.
type Opening struct {
	DECSOpen *decs.DECSOpening
}

// RowInput specifies one logical LVCS row. PolyCoeffs takes precedence over
// Poly; either direct representation is checked against Head before commitment.
type RowInput struct {
	Head []uint64
	Poly *ring.Poly // optional: coefficient-form polynomial to commit directly (ring-backed)
	// PolyCoeffs optionally provides a formal coefficient slice to commit directly.
	// When set, it takes precedence over Poly and is valid in explicit-domain mode
	// even when degree exceeds ringQ.N-1.
	PolyCoeffs     []uint64
	tail           []uint64
	headProvenance *directHeadProvenance
}

// LayoutSegment tracks a contiguous row slice within the global oracle.
type LayoutSegment struct {
	Offset int
	Count  int
}

func (s LayoutSegment) end() int {
	return s.Offset + s.Count
}

// OracleLayout partitions the LVCS oracle rows into witness and mask regions.
type OracleLayout struct {
	Witness LayoutSegment
	Mask    LayoutSegment
}

// OracleResponses mirrors the prover’s oracle evaluations split by layout.
type OracleResponses struct {
	Witness [][]uint64
	Mask    [][]uint64
}

// ProverKey holds everything the prover needs between Commit and Eval.
type ProverKey struct {
	DecsProver *decs.Prover // underlying DECS prover

	RootHash []byte // full DECS Merkle root hash
	Context  decs.CommitmentContext

	rows          []RowInput // materialized rows including tails
	rowPolyCoeffs [][]uint64 // formal row coefficients, one non-empty row per input
	tailLength    int        // ℓ
	layout        OracleLayout

	preparedDomain *swdomain.Prepared
	workerCount    int

	// headMatchesCommitted records which row heads were either used to
	// interpolate the committed polynomial or checked against it.
	headMatchesCommitted []bool
}

// CommitConfig contains the protocol geometry fixed when an LVCS commitment
// is created. Layout cannot be changed after commitment.
type CommitConfig struct {
	TailLength int
	DECSParams decs.Params
	Layout     OracleLayout
}

// CommitOptions carries non-transcript execution controls.
type CommitOptions struct {
	// PhaseRecorder receives bounded stage durations when non-nil.
	PhaseRecorder decs.CommitPhaseRecorder
	// DecsWorkerCount bounds DECS work. Zero selects one worker; protocol
	// callers pass their validated proof-wide budget.
	DecsWorkerCount int
	// DecsChunkLeaves selects the deterministic DECS leaf chunk size.
	DecsChunkLeaves int
	// Entropy supplies prover-local LVCS tails and DECS tapes. Nil selects
	// crypto/rand.Reader. It never enters public context or transcript identity.
	Entropy           io.Reader
	commitmentContext *decs.CommitmentContext
	preparedDomain    *swdomain.Prepared
}

// Commit binds rows to an immutable domain whose range and distinctness checks
// have already succeeded.
func Commit(
	ringQ *ring.Ring,
	rows []RowInput,
	config CommitConfig,
	prepared *swdomain.Prepared,
	ctx decs.CommitmentContext,
	opts CommitOptions,
) ([]byte, *ProverKey, error) {
	if err := ctx.Validate(); err != nil {
		return nil, nil, err
	}
	if prepared == nil {
		return nil, nil, fmt.Errorf("lvcs: prepared domain is nil")
	}
	if len(rows) == 0 {
		return nil, nil, fmt.Errorf("lvcs: commit requires non-empty rows")
	}
	if config.Layout.Witness.Count+config.Layout.Mask.Count == 0 {
		return nil, nil, fmt.Errorf("lvcs: commit requires a non-empty oracle layout")
	}
	if err := validateLayout(len(rows), config.Layout); err != nil {
		return nil, nil, fmt.Errorf("lvcs: commit oracle layout: %w", err)
	}
	ctxCopy := ctx
	ctxCopy.Salt = append([]byte(nil), ctx.Salt...)
	opts.commitmentContext = &ctxCopy
	opts.preparedDomain = prepared
	prover, err := commitPreparedRows(ringQ, rows, config.TailLength, config.DECSParams, config.Layout, opts)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), prover.RootHash...), prover, nil
}

// commitPreparedRows commits rows against the immutable domain carried by
// opts. Omega and its mask extension are the corresponding domain prefixes.
func commitPreparedRows(
	ringQ *ring.Ring,
	rows []RowInput,
	ell int,
	params decs.Params,
	layout OracleLayout,
	opts CommitOptions,
) (
	prover *ProverKey,
	err error,
) {
	if ringQ == nil || len(ringQ.Modulus) != 1 {
		err = fmt.Errorf("lvcs: commit requires a single-modulus non-nil ring")
		return
	}
	if ell <= 0 {
		err = fmt.Errorf("lvcs: commit requires ell > 0")
		return
	}

	nrows := len(rows)
	if nrows == 0 {
		err = fmt.Errorf("lvcs: commit requires non-empty rows")
		return
	}
	if opts.preparedDomain == nil {
		err = fmt.Errorf("lvcs: commit requires a prepared domain")
		return
	}
	q0 := ringQ.Modulus[0]
	binding := opts.preparedDomain.Binding()
	if binding.Q != q0 {
		err = fmt.Errorf("lvcs: prepared-domain modulus=%d want=%d", binding.Q, q0)
		return
	}
	if binding.Ell != ell {
		err = fmt.Errorf("lvcs: prepared-domain ell=%d want=%d", binding.Ell, ell)
		return
	}
	requiredPoints := binding.OmegaSize + 2*ell
	if requiredPoints > opts.preparedDomain.Len() {
		err = fmt.Errorf("lvcs: prepared domain has %d points, need %d", opts.preparedDomain.Len(), requiredPoints)
		return
	}
	points := opts.preparedDomain.CopyRange(0, requiredPoints)

	entropy := opts.Entropy
	if entropy == nil {
		entropy = rand.Reader
	}
	normalised, rowCoeffPolys, headMatchesCommitted, err := prepareCommitRows(
		ringQ, rows, ell, params, points, opts.preparedDomain, entropy, opts.PhaseRecorder,
	)
	if err != nil {
		return nil, err
	}

	// DECS commits the coefficient-form rows directly.
	dprover, err := decs.NewPreparedProver(ringQ, rowCoeffPolys, params, opts.preparedDomain)
	if err != nil {
		return
	}
	maskSamplingStarted := time.Time{}
	if opts.PhaseRecorder != nil {
		maskSamplingStarted = time.Now()
	}
	maskRows, sampleErr := sampleFormalMaskRows(entropy, params.Eta, params.Degree, q0)
	if sampleErr != nil {
		err = fmt.Errorf("lvcs: sample mask polynomials: %w", sampleErr)
		return
	}
	if err = dprover.BindMaskPolynomials(maskRows); err != nil {
		err = fmt.Errorf("lvcs: bind mask polynomials: %w", err)
		return
	}
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration("lvcs.mask_sampling", time.Since(maskSamplingStarted))
	}
	defer func() {
		if err != nil {
			dprover.ReleaseTapes()
		}
	}()
	workerCount := opts.DecsWorkerCount
	if workerCount == 0 {
		workerCount = 1
	}
	decsOpts := decs.CommitOptions{
		PhaseRecorder: opts.PhaseRecorder,
		WorkerCount:   workerCount,
		ChunkLeaves:   opts.DecsChunkLeaves,
		Entropy:       entropy,
	}
	if opts.commitmentContext == nil {
		err = fmt.Errorf("lvcs: commit requires a commitment context")
		return
	}
	rootHash, err := dprover.CommitWithOptions(*opts.commitmentContext, decsOpts)
	if err != nil {
		return
	}
	prover = &ProverKey{
		DecsProver:           dprover,
		RootHash:             append([]byte(nil), rootHash...),
		rows:                 normalised,
		rowPolyCoeffs:        rowCoeffPolys,
		tailLength:           ell,
		preparedDomain:       opts.preparedDomain,
		workerCount:          workerCount,
		headMatchesCommitted: headMatchesCommitted,
		layout:               layout,
	}
	if opts.commitmentContext != nil {
		prover.Context = *opts.commitmentContext
		prover.Context.Salt = append([]byte(nil), opts.commitmentContext.Salt...)
	}
	return
}

func prepareCommitRows(
	ringQ *ring.Ring,
	rows []RowInput,
	ell int,
	params decs.Params,
	points []uint64,
	prepared *swdomain.Prepared,
	entropy io.Reader,
	recorder decs.CommitPhaseRecorder,
) ([]RowInput, [][]uint64, []bool, error) {
	q := ringQ.Modulus[0]
	ncols := len(rows[0].Head)
	if ncols <= 0 {
		return nil, nil, nil, fmt.Errorf("lvcs: commit rows must have non-empty heads")
	}
	if prepared != nil && prepared.Binding().OmegaSize != ncols {
		return nil, nil, nil, fmt.Errorf("lvcs: prepared-domain omega size=%d want=%d", prepared.Binding().OmegaSize, ncols)
	}
	if len(points) < ncols+2*ell {
		return nil, nil, nil, fmt.Errorf("lvcs: commit needs |E| >= ncols+2*ell (nLeaves=%d ncols=%d ell=%d)", len(points), ncols, ell)
	}
	interpolation, err := getInterpolationPlan(points[:ncols+ell], ncols, ell, q)
	if err != nil {
		return nil, nil, nil, err
	}
	normalized := make([]RowInput, len(rows))
	coefficients := make([][]uint64, len(rows))
	headMatches := make([]bool, len(rows))
	for index, input := range rows {
		if input.Poly != nil || len(input.PolyCoeffs) > 0 {
			normalized[index], coefficients[index], headMatches[index], err = prepareDirectCommitRow(
				ringQ, input, index, ell, params, points, prepared, ncols, q,
			)
		} else {
			normalized[index], err = prepareSampledCommitRow(input, index, ell, ncols, q, entropy)
			headMatches[index] = err == nil
		}
		if err != nil {
			return nil, nil, nil, err
		}
	}
	started := time.Time{}
	if recorder != nil {
		started = time.Now()
	}
	for index, row := range normalized {
		if coefficients[index] != nil {
			continue
		}
		coefficients[index], err = interpolateRowCoeffsWithPlan(row.Head, row.tail, interpolation)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if recorder != nil {
		recorder.RecordDuration("lvcs.row_interpolation", time.Since(started))
	}
	return normalized, coefficients, headMatches, nil
}

func prepareDirectCommitRow(
	ringQ *ring.Ring,
	input RowInput,
	rowIndex, ell int,
	params decs.Params,
	points []uint64,
	prepared *swdomain.Prepared,
	ncols int,
	q uint64,
) (RowInput, []uint64, bool, error) {
	if params.Degree < 0 {
		return RowInput{}, nil, false, fmt.Errorf("lvcs: invalid degree %d for ring degree %d", params.Degree, ringQ.N)
	}
	var coefficients []uint64
	if len(input.PolyCoeffs) > 0 {
		coefficients = trimCoeffsMod(input.PolyCoeffs, q)
	} else {
		coefficients = trimCoeffsMod(input.Poly.Coeffs[0], q)
	}
	for index := params.Degree + 1; index < len(coefficients); index++ {
		if coefficients[index] != 0 {
			return RowInput{}, nil, false, fmt.Errorf("lvcs: row %d polynomial coefficient %d exceeds degree bound %d", rowIndex, index, params.Degree)
		}
	}
	authenticated := directHeadProvenanceMatches(input, coefficients, prepared, ncols)
	trusted := authenticated && len(input.Head) > 0
	head := make([]uint64, ncols)
	if trusted {
		if len(input.Head) != ncols {
			return RowInput{}, nil, false, fmt.Errorf("lvcs: row %d authenticated head length=%d want=%d", rowIndex, len(input.Head), ncols)
		}
		for index, value := range input.Head {
			head[index] = value % q
		}
	} else {
		for index := range head {
			head[index] = evalPolyCoeffs(coefficients, points[index]%q, q)
		}
		if err := checkCommitValues("head", rowIndex, input.Head, head, q); err != nil {
			return RowInput{}, nil, false, err
		}
	}
	tail := make([]uint64, ell)
	for index := range tail {
		tail[index] = evalPolyCoeffs(coefficients, points[ncols+index]%q, q)
	}
	if err := checkCommitValues("tail", rowIndex, input.tail, tail, q); err != nil {
		return RowInput{}, nil, false, err
	}
	return RowInput{Head: head, tail: tail}, coefficients, true, nil
}

func prepareSampledCommitRow(input RowInput, rowIndex, ell, ncols int, q uint64, entropy io.Reader) (RowInput, error) {
	if len(input.Head) != ncols {
		return RowInput{}, fmt.Errorf("lvcs: row %d head length=%d want=%d", rowIndex, len(input.Head), ncols)
	}
	tail := make([]uint64, ell)
	switch {
	case input.tail == nil:
		for index := range tail {
			value, err := sampleUniformFieldElement(entropy, q)
			if err != nil {
				return RowInput{}, fmt.Errorf("lvcs: sample row %d tail: %w", rowIndex, err)
			}
			tail[index] = value
		}
	case len(input.tail) != ell:
		return RowInput{}, fmt.Errorf("lvcs: row %d tail length=%d want=%d", rowIndex, len(input.tail), ell)
	default:
		for index, value := range input.tail {
			tail[index] = value % q
		}
	}
	return RowInput{Head: append([]uint64(nil), input.Head...), tail: tail}, nil
}

func sampleFormalMaskRows(entropy io.Reader, count, degree int, modulus uint64) ([][]uint64, error) {
	if entropy == nil || count <= 0 || degree < 0 || modulus < 2 {
		return nil, fmt.Errorf("invalid mask-sampling parameters")
	}
	rows := make([][]uint64, count)
	for rowIndex := range rows {
		row := make([]uint64, degree+1)
		for coefficientIndex := range row {
			value, err := sampleUniformFieldElement(entropy, modulus)
			if err != nil {
				return nil, err
			}
			row[coefficientIndex] = value
		}
		rows[rowIndex] = row
	}
	return rows, nil
}

func sampleUniformFieldElement(entropy io.Reader, modulus uint64) (uint64, error) {
	if entropy == nil || modulus < 2 {
		return 0, fmt.Errorf("invalid field-element sampler")
	}
	limit := ^uint64(0) - (^uint64(0) % modulus)
	var encoded [8]byte
	for {
		if _, err := io.ReadFull(entropy, encoded[:]); err != nil {
			return 0, err
		}
		value := binary.LittleEndian.Uint64(encoded[:])
		if value < limit {
			return value % modulus, nil
		}
	}
}

func checkCommitValues(name string, rowIndex int, supplied, expected []uint64, q uint64) error {
	if supplied == nil {
		return nil
	}
	if len(supplied) != len(expected) {
		return fmt.Errorf("lvcs: row %d %s length=%d want=%d", rowIndex, name, len(supplied), len(expected))
	}
	for index, value := range supplied {
		if value%q != expected[index] {
			return fmt.Errorf("lvcs: row %d %s[%d]=%d want=%d", rowIndex, name, index, value%q, expected[index])
		}
	}
	return nil
}

// EvaluateTailLinearForms evaluates each request's linear form over the
// prover's sampled tail rows.
func EvaluateTailLinearForms(
	ringQ *ring.Ring,
	prover *ProverKey,
	coefficientRows [][]uint64,
) ([][]uint64, error) {
	if prover == nil {
		return nil, fmt.Errorf("lvcs: prover is nil")
	}
	nrows := len(prover.rows)
	m := len(coefficientRows)
	if nrows == 0 {
		return nil, fmt.Errorf("lvcs: prover has no rows")
	}
	ell := prover.tailLength
	q0 := ringQ.Modulus[0]

	for k := 0; k < m; k++ {
		if len(coefficientRows[k]) != nrows {
			return nil, fmt.Errorf("lvcs: request %d coefficient count=%d want=%d", k, len(coefficientRows[k]), nrows)
		}
	}

	// The configured q0 is a ~20-bit prime, so many reduced products can be
	// accumulated before a Barrett reduction. Keep the generic reduction path
	// for wider moduli, and derive the block size with room for the reduced value
	// carried from the previous block.
	red := modarith.NewReducer64(q0)
	maxLazyTerms := red.MaxLazyAccumulationTerms()
	lazy := maxLazyTerms > 0
	safeBlock := nrows
	if lazy && maxLazyTerms < uint64(safeBlock) {
		safeBlock = int(maxLazyTerms)
	}
	// One contiguous backing block instead of m separate allocations.
	backing := make([]uint64, m*ell)
	bar := make([][]uint64, m)
	for k := 0; k < m; k++ {
		bar[k] = backing[k*ell : (k+1)*ell : (k+1)*ell]
	}
	compute := func(k int) {
		acc := bar[k]
		coeffs := coefficientRows[k]
		if !lazy {
			for j := 0; j < nrows; j++ {
				row := prover.rows[j].tail
				for i := 0; i < ell; i++ {
					acc[i] = modarith.MulAdd(acc[i], coeffs[j], row[i], q0)
				}
			}
			return
		}
		sinceReduce := 0
		for j := 0; j < nrows; j++ {
			cij := coeffs[j]
			if cij >= q0 {
				cij %= q0
			}
			if cij == 0 {
				continue
			}
			row := prover.rows[j].tail
			i := 0
			limit := ell - ell%4
			for ; i < limit; i += 4 {
				r0, r1 := row[i], row[i+1]
				r2, r3 := row[i+2], row[i+3]
				if r0 >= q0 {
					r0 %= q0
				}
				if r1 >= q0 {
					r1 %= q0
				}
				if r2 >= q0 {
					r2 %= q0
				}
				if r3 >= q0 {
					r3 %= q0
				}
				acc[i] += cij * r0
				acc[i+1] += cij * r1
				acc[i+2] += cij * r2
				acc[i+3] += cij * r3
			}
			for ; i < ell; i++ {
				r := row[i]
				if r >= q0 {
					r %= q0
				}
				acc[i] += cij * r
			}
			if sinceReduce++; sinceReduce == safeBlock {
				for i := 0; i < ell; i++ {
					acc[i] = red.Reduce(acc[i])
				}
				sinceReduce = 0
			}
		}
		for i := 0; i < ell; i++ {
			acc[i] = red.Reduce(acc[i])
		}
	}
	// Each request row is independent, so fan out over k; small inputs stay serial.
	workers := prover.workerCount
	if workers <= 0 {
		workers = 1
	}
	if workers > m {
		workers = m
	}
	if workers <= 1 || m < 8 || m*ell < 1<<14 {
		for k := 0; k < m; k++ {
			compute(k)
		}
		return bar, nil
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		start := worker * m / workers
		end := (worker + 1) * m / workers
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for k := start; k < end; k++ {
				compute(k)
			}
		}(start, end)
	}
	wg.Wait()
	return bar, nil
}

// Open returns a checked selective-tape opening. Duplicate or invalid
// indices are rejected rather than silently producing a malformed proof.
func Open(prover *ProverKey, indices []int) (*Opening, error) {
	if prover == nil || prover.DecsProver == nil {
		return nil, fmt.Errorf("lvcs: opening requires an initialized prover")
	}
	if err := prover.Context.Validate(); err != nil {
		return nil, fmt.Errorf("lvcs: opening commitment context: %w", err)
	}
	opening, err := prover.DecsProver.EvalOpen(indices)
	if err != nil {
		return nil, err
	}
	return &Opening{DECSOpen: opening}, nil
}

func validateLayout(total int, layout OracleLayout) error {
	if total < 0 {
		return fmt.Errorf("validateLayout: negative total rows")
	}
	if layout.Witness.Offset < 0 || layout.Witness.Count < 0 {
		return fmt.Errorf("validateLayout: invalid witness segment %+v", layout.Witness)
	}
	if layout.Mask.Offset < 0 || layout.Mask.Count < 0 {
		return fmt.Errorf("validateLayout: invalid mask segment %+v", layout.Mask)
	}
	if layout.Witness.Offset > total || layout.Witness.Count > total-layout.Witness.Offset {
		return fmt.Errorf("validateLayout: witness segment offset=%d count=%d exceeds total rows=%d", layout.Witness.Offset, layout.Witness.Count, total)
	}
	if layout.Mask.Offset > total || layout.Mask.Count > total-layout.Mask.Offset {
		return fmt.Errorf("validateLayout: mask segment offset=%d count=%d exceeds total rows=%d", layout.Mask.Offset, layout.Mask.Count, total)
	}
	if overlap(layout.Witness, layout.Mask) {
		return fmt.Errorf("validateLayout: witness and mask segments overlap")
	}
	if layout.Witness.Offset != 0 || layout.Mask.Offset != layout.Witness.end() || layout.Mask.end() != total {
		return fmt.Errorf("validateLayout: segments must form the canonical witness-then-mask partition of %d rows", total)
	}
	return nil
}

func overlap(a, b LayoutSegment) bool {
	if a.Count == 0 || b.Count == 0 {
		return false
	}
	return a.Offset < b.end() && b.Offset < a.end()
}

// OracleLayout returns the immutable row partition fixed by Commit.
func (pk *ProverKey) OracleLayout() OracleLayout {
	if pk == nil {
		return OracleLayout{}
	}
	return pk.layout
}

// EvalOracle evaluates the committed rows at the provided points using the
// immutable layout fixed by Commit.
func EvalOracle(
	ringQ *ring.Ring,
	prover *ProverKey,
	points []uint64,
) (OracleResponses, error) {
	if ringQ == nil {
		return OracleResponses{}, fmt.Errorf("lvcs: evaluation ring is nil")
	}
	if prover == nil {
		return OracleResponses{}, fmt.Errorf("lvcs: evaluation prover is nil")
	}
	totalRows := len(prover.rows)
	if totalRows != len(prover.rowPolyCoeffs) {
		return OracleResponses{}, fmt.Errorf("lvcs: row count=%d coefficient-row count=%d", totalRows, len(prover.rowPolyCoeffs))
	}
	effective := prover.layout
	if err := validateLayout(totalRows, effective); err != nil {
		return OracleResponses{}, err
	}

	resp := OracleResponses{
		Witness: make([][]uint64, effective.Witness.Count),
		Mask:    make([][]uint64, effective.Mask.Count),
	}

	if len(ringQ.Modulus) != 1 {
		return OracleResponses{}, fmt.Errorf("lvcs: evaluation requires a single-modulus ring")
	}
	q0 := ringQ.Modulus[0]
	if isExactOmegaHeadRequest(prover, points) {
		copyHeads := func(segment LayoutSegment, destination [][]uint64) error {
			for rowIndex := segment.Offset; rowIndex < segment.end(); rowIndex++ {
				if len(prover.rows[rowIndex].Head) != len(points) {
					return fmt.Errorf("lvcs: row %d head length=%d want=%d", rowIndex, len(prover.rows[rowIndex].Head), len(points))
				}
				values := make([]uint64, len(points))
				for pointIndex, value := range prover.rows[rowIndex].Head {
					values[pointIndex] = value % q0
				}
				destination[rowIndex-segment.Offset] = values
			}
			return nil
		}
		if err := copyHeads(effective.Witness, resp.Witness); err != nil {
			return OracleResponses{}, err
		}
		if err := copyHeads(effective.Mask, resp.Mask); err != nil {
			return OracleResponses{}, err
		}
		return resp, nil
	}
	evalSegment := func(seg LayoutSegment, dest [][]uint64) error {
		if seg.Count == 0 {
			return nil
		}
		for rowIdx := seg.Offset; rowIdx < seg.end(); rowIdx++ {
			coeffs := prover.rowPolyCoeffs[rowIdx]
			if len(coeffs) == 0 {
				return fmt.Errorf("lvcs: row %d has no coefficient representation", rowIdx)
			}
			vals := make([]uint64, len(points))
			for i, pt := range points {
				vals[i] = evalPolyCoeffs(coeffs, pt%q0, q0)
			}
			dest[rowIdx-seg.Offset] = vals
		}
		return nil
	}

	if err := evalSegment(effective.Witness, resp.Witness); err != nil {
		return OracleResponses{}, err
	}
	if err := evalSegment(effective.Mask, resp.Mask); err != nil {
		return OracleResponses{}, err
	}
	return resp, nil
}

func isExactOmegaHeadRequest(prover *ProverKey, points []uint64) bool {
	if prover == nil || len(prover.rows) == 0 {
		return false
	}
	ncols := len(prover.rows[0].Head)
	if ncols == 0 || len(points) != ncols {
		return false
	}
	if len(prover.headMatchesCommitted) != len(prover.rows) {
		return false
	}
	for _, matches := range prover.headMatchesCommitted {
		if !matches {
			return false
		}
	}
	if prover.preparedDomain == nil {
		return false
	}
	binding := prover.preparedDomain.Binding()
	if binding.OmegaSize != ncols || prover.preparedDomain.Len() < ncols {
		return false
	}
	for pointIndex, point := range points {
		if point != prover.preparedDomain.At(pointIndex) {
			return false
		}
	}
	return true
}

func trimCoeffsMod(coeffs []uint64, mod uint64) []uint64 {
	if len(coeffs) == 0 {
		return []uint64{0}
	}
	out := make([]uint64, len(coeffs))
	for i := range coeffs {
		out[i] = coeffs[i] % mod
	}
	last := len(out) - 1
	for last > 0 && out[last] == 0 {
		last--
	}
	return out[:last+1]
}

func evalPolyCoeffs(coeffs []uint64, x, mod uint64) uint64 {
	res := uint64(0)
	for i := len(coeffs) - 1; i >= 0; i-- {
		res = modarith.Mul(res, x%mod, mod)
		res = modarith.Add(res, coeffs[i]%mod, mod)
		if i == 0 {
			break
		}
	}
	return res % mod
}
