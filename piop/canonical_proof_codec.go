package piop

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// canonicalProofKind identifies the statement-specific relation whose layout
// is reconstructed from trusted verifier inputs. It is not a free-form wire
// dimension.
type canonicalProofKind uint8

const (
	canonicalProofIssuance canonicalProofKind = 1
	canonicalProofShowing  canonicalProofKind = 2
)

// canonicalProofContext supplies every public value which is deliberately not
// represented in the canonical format proof wire.
type canonicalProofContext struct {
	Kind    canonicalProofKind
	Public  publicInputs
	Options ProfileConfig
}

// PreparedExecutionContext is an immutable, public-only compilation of one
// canonical proof relation. It owns all backing data and is bound to the full
// public statement, profile manifest, phase, layout, field, domain, and codec
// geometry. It contains no witness, tape, salt, mask, or proof randomness.
type PreparedExecutionContext struct {
	geometry *canonicalProofGeometry
}

// prepareExecutionContext compiles the deterministic codec/replay geometry
// once. Local scheduling and recorders are deliberately excluded from the
// binding and can vary between uses without changing proof identity.
func prepareExecutionContext(ctx canonicalProofContext) (*PreparedExecutionContext, error) {
	ctx.Public = clonePublicInputsOwned(ctx.Public)
	geometry, err := deriveCanonicalProofGeometry(ctx)
	if err != nil {
		return nil, err
	}
	return &PreparedExecutionContext{geometry: geometry}, nil
}

// PrepareIssuanceProofContext compiles canonical codec and replay geometry
// from the phase-specific issuance statement.
func PrepareIssuanceProofContext(statement IssuanceStatement, config ProfileConfig) (*PreparedExecutionContext, error) {
	return prepareExecutionContext(canonicalProofContext{
		Kind: canonicalProofIssuance, Public: statement.publicInputs(), Options: config,
	})
}

// PrepareShowingProofContext compiles canonical codec and replay geometry from
// the phase-specific showing statement.
func PrepareShowingProofContext(statement ShowingStatement, config ProfileConfig) (*PreparedExecutionContext, error) {
	return prepareExecutionContext(canonicalProofContext{
		Kind: canonicalProofShowing, Public: statement.publicInputs(), Options: config,
	})
}

var (
	canonicalIssuanceProofMagic = [10]byte{'S', 'P', 'R', 'P', 'R', 'O', 'O', 'F', 'I', 'S'}
	canonicalShowingProofMagic  = [10]byte{'S', 'P', 'R', 'P', 'R', 'O', 'O', 'F', 'S', 'H'}
)

const (
	canonicalFqBitWidth = 20
	// The strict target wires are well below 128 KiB. A one-MiB hard ceiling
	// leaves generous headroom while keeping arbitrary-input decoder and fuzz
	// allocations predictably bounded.
	canonicalProofMaxBytes    = 1 << 20
	canonicalProofMaxElements = 64 << 20
)

type canonicalProofGeometry struct {
	ctx              canonicalProofContext
	opts             proofConfig
	pub              publicInputs
	ringQ            *ring.Ring
	q                uint64
	layout           rowLayout
	omegaWitness     []uint64
	qConstantWeights []uint64
	domainPoints     []uint64
	K                *kf.Field
	omegaExtra       kf.Elem
	muInv            kf.Elem
	fparCount        int
	faggCount        int
	logicalRows      int
	witnessLayers    int
	replayRows       int
	maskRows         int
	totalRows        int
	queryCount       int
	rowDegree        int
	dQ               int
	rRows            int
	rCols            int
	qRows            int
	qCols            int
	qWireCols        int
	vRows            int
	vCols            int
	vRowWidths       []int
	vWireElements    int
	barRows          int
	barCols          int
	openingEntries   int
	openingPCols     int
	hashBytes        int
	tapeBytes        int
	saltBytes        int
	merkleDepth      int
	worstAuthNodes   int
	publicStatement  []byte
}

type canonicalProofMatrices struct {
	r            [][]uint64
	qPayload     [][]uint64
	qCompact     [][]uint64
	qCompactWire []byte
	vTargets     [][]uint64
	barSets      [][]uint64
}

// MarshalCanonicalProofPrepared preserves the exact canonical wire while
// reusing validated geometry. The optional recorder is operational only.
func MarshalCanonicalProofPrepared(proof *Proof, prepared *PreparedExecutionContext, recorder *PhaseRecorder) ([]byte, error) {
	if prepared == nil || prepared.geometry == nil {
		return nil, errors.New("PIOP: canonical proof: nil prepared execution context")
	}
	started := phaseTimingStart(recorder)
	out, err := marshalCanonicalProofWithGeometry(proof, prepared.geometry)
	if recorder != nil {
		recorder.RecordDuration(canonicalProofPhasePrefix(prepared.geometry.ctx.Kind)+".canonical_encode", time.Since(started))
	}
	return out, err
}

func marshalCanonicalProofWithGeometry(proof *Proof, geometry *canonicalProofGeometry) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("PIOP: canonical proof: nil proof")
	}
	if geometry == nil {
		return nil, errors.New("PIOP: canonical proof: nil trusted geometry")
	}
	if err := rejectCanonicalProofForbidden(proof); err != nil {
		return nil, err
	}
	qCompact, err := canonicalQKernelCompactWithWeights(proof.QPayloadMatrix(), geometry.qConstantWeights, geometry.q)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: compact QPayload: %w", err)
	}
	packedQ, err := packCanonicalFqMatrixRadixQ(qCompact, geometry.q)
	if err != nil {
		return nil, err
	}
	// All source matrices are read-only for the remainder of encoding. The
	// previous eager deep copies duplicated several large proof components even
	// though validation, transcript reconstruction, and packing never mutate
	// them. The compact Q matrix is newly owned because it is also the exact wire
	// representation needed below.
	matrices := canonicalProofMatrices{
		r:            proof.R,
		qCompact:     qCompact,
		qCompactWire: packedQ,
		vTargets:     proof.VTargetsMatrix(),
		barSets:      proof.BarSetsMatrix(),
	}
	if err := validateCanonicalProofMatrices(geometry, matrices); err != nil {
		return nil, err
	}
	expected, err := reconstructCanonicalProofEnvelope(geometry, proofRootBytes(proof), proof.Salt, proof.Ctr, matrices)
	if err != nil {
		return nil, err
	}
	if err := validateCanonicalProofEnvelope(proof, expected, geometry); err != nil {
		return nil, err
	}

	openingWire, err := marshalCanonicalOpening(proof.PCSOpening, expected.Tail, geometry)
	if err != nil {
		return nil, err
	}

	packedR, err := packCanonicalFqMatrixRadixQ(matrices.r, geometry.q)
	if err != nil {
		return nil, err
	}
	packedV, err := marshalCanonicalVTargets(matrices.vTargets, geometry)
	if err != nil {
		return nil, err
	}
	packedBar, err := packCanonicalFqMatrixRadixQ(matrices.barSets, geometry.q)
	if err != nil {
		return nil, err
	}

	root := proofRootBytes(proof)
	// Reserve the complete wire once. Forty bytes is the exact maximum for four
	// uint64 varints, so valid counters cannot force a growth allocation and
	// copy while the matrices are appended.
	header, err := canonicalProofMagicForKind(geometry.ctx.Kind)
	if err != nil {
		return nil, err
	}
	capacity := len(header) + len(root) + len(proof.Salt) + 4*binary.MaxVarintLen64 +
		len(packedR) + len(packedQ) + len(packedV) + len(packedBar) + len(openingWire)
	out := make([]byte, 0, capacity)
	out = append(out, header...)
	out = append(out, root...)
	out = append(out, proof.Salt...)
	for _, counter := range proof.Ctr {
		out = appendCanonicalUvarint(out, counter)
	}
	out = append(out, packedR...)
	out = append(out, packedQ...)
	out = append(out, packedV...)
	out = append(out, packedBar...)
	out = append(out, openingWire...)
	if len(out) > canonicalProofMaxBytes {
		return nil, fmt.Errorf("PIOP: canonical proof: output size %d exceeds codec limit", len(out))
	}
	return out, nil
}

// UnmarshalCanonicalProofPrepared parses with an immutable trusted geometry.
func UnmarshalCanonicalProofPrepared(data []byte, prepared *PreparedExecutionContext, recorder *PhaseRecorder) (*Proof, error) {
	if prepared == nil || prepared.geometry == nil {
		return nil, errors.New("PIOP: canonical proof: nil prepared execution context")
	}
	started := phaseTimingStart(recorder)
	proof, err := unmarshalCanonicalProofWithGeometry(data, prepared.geometry)
	if recorder != nil {
		recorder.RecordDuration(canonicalProofPhasePrefix(prepared.geometry.ctx.Kind)+".canonical_decode", time.Since(started))
	}
	return proof, err
}

func canonicalProofPhasePrefix(kind canonicalProofKind) string {
	if kind == canonicalProofIssuance {
		return "issuance"
	}
	if kind == canonicalProofShowing {
		return "showing"
	}
	return "proof"
}

// unmarshalCanonicalProofWithGeometry is the exact production decode path
// with trusted geometry supplied by the caller. It lets exhaustive boundary
// tests compile the relation once rather than once per truncated prefix.
func unmarshalCanonicalProofWithGeometry(data []byte, geometry *canonicalProofGeometry) (*Proof, error) {
	if geometry == nil {
		return nil, errors.New("PIOP: canonical proof: nil trusted geometry")
	}
	if len(data) > canonicalProofMaxBytes {
		return nil, fmt.Errorf("PIOP: canonical proof: input size %d exceeds codec limit", len(data))
	}
	reader, err := newCanonicalProofReader(data, geometry.ctx.Kind)
	if err != nil {
		return nil, err
	}
	return unmarshalCanonicalProofBody(&reader, geometry)
}

func newCanonicalProofReader(data []byte, kind canonicalProofKind) (canonicalProofReader, error) {
	reader := canonicalProofReader{data: data}
	want, err := canonicalProofMagicForKind(kind)
	if err != nil {
		return canonicalProofReader{}, err
	}
	magic, err := reader.take(len(want))
	if err != nil {
		return canonicalProofReader{}, err
	}
	if !bytes.Equal(magic, want) {
		return canonicalProofReader{}, errors.New("PIOP: canonical proof: wrong proof kind or bad magic")
	}
	return reader, nil
}

func canonicalProofMagicForKind(kind canonicalProofKind) ([]byte, error) {
	switch kind {
	case canonicalProofIssuance:
		return canonicalIssuanceProofMagic[:], nil
	case canonicalProofShowing:
		return canonicalShowingProofMagic[:], nil
	default:
		return nil, fmt.Errorf("PIOP: canonical proof: unsupported proof kind %d", kind)
	}
}

func unmarshalCanonicalProofBody(reader *canonicalProofReader, geometry *canonicalProofGeometry) (*Proof, error) {
	root, err := reader.take(geometry.hashBytes)
	if err != nil {
		return nil, err
	}
	salt, err := reader.take(geometry.saltBytes)
	if err != nil {
		return nil, err
	}
	var counters [4]uint64
	for i := range counters {
		counters[i], err = reader.uvarint()
		if err != nil {
			return nil, fmt.Errorf("PIOP: canonical proof: counter %d: %w", i, err)
		}
	}
	fixedPayloadBytes, err := canonicalProofFixedPayloadBytes(geometry)
	if err != nil {
		return nil, err
	}
	expectedBytes := reader.off + fixedPayloadBytes
	if expectedBytes > canonicalProofMaxBytes {
		return nil, fmt.Errorf("PIOP: canonical proof: expected size %d exceeds codec limit", expectedBytes)
	}
	if len(reader.data) < expectedBytes {
		return nil, fmt.Errorf("PIOP: canonical proof: truncated input (got %d bytes, want %d)", len(reader.data), expectedBytes)
	}
	maxExpectedBytes := expectedBytes + geometry.worstAuthNodes*geometry.hashBytes
	if len(reader.data) > maxExpectedBytes {
		return nil, fmt.Errorf("PIOP: canonical proof: input exceeds exact-frontier bound by %d bytes", len(reader.data)-maxExpectedBytes)
	}
	r, err := takeCanonicalFqMatrixRadixQ(reader, geometry.rRows, geometry.rCols, geometry.q, "R")
	if err != nil {
		return nil, err
	}
	qCompact, err := unmarshalCanonicalQPayload(reader, geometry)
	if err != nil {
		return nil, err
	}
	vTargets, err := unmarshalCanonicalVTargets(reader, geometry)
	if err != nil {
		return nil, err
	}
	barSets, err := takeCanonicalFqMatrixRadixQ(reader, geometry.barRows, geometry.barCols, geometry.q, "BarSets")
	if err != nil {
		return nil, err
	}
	matrices := canonicalProofMatrices{r: r, qCompact: qCompact, vTargets: vTargets, barSets: barSets}
	proof, err := reconstructCanonicalProof(geometry, root, salt, counters, matrices)
	if err != nil {
		return nil, err
	}
	opening, err := unmarshalCanonicalOpening(reader, proof.Tail, geometry)
	if err != nil {
		return nil, err
	}
	if reader.remaining() != 0 {
		return nil, fmt.Errorf("PIOP: canonical proof: trailing data (%d bytes)", reader.remaining())
	}
	proof.PCSOpening = opening
	if err := validateSmallFieldProof(proof); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: reconstructed metadata: %w", err)
	}
	return proof, nil
}

// canonicalProofFixedPayloadBytes returns the exact number of bytes after
// the four variable-width counters and before the transcript-derived Merkle
// frontier. The frontier length is exact but becomes known only after the
// fixed matrices reconstruct the Fiat--Shamir tail.
func canonicalProofFixedPayloadBytes(g *canonicalProofGeometry) (int, error) {
	if g == nil {
		return 0, errors.New("PIOP: canonical proof: nil trusted geometry")
	}
	total := 0
	addElements := func(count int) error {
		if count <= 0 || count > canonicalProofMaxElements {
			return fmt.Errorf("PIOP: canonical proof: invalid or excessive element count %d", count)
		}
		width, err := canonicalRadixQElementsByteLen(count, g.q)
		if err != nil {
			return err
		}
		if width < 0 || total > canonicalProofMaxBytes-width {
			return errors.New("PIOP: canonical proof: fixed payload size overflow")
		}
		total += width
		return nil
	}
	addPacked := func(rows, cols int) error {
		count, err := checkedCanonicalElementCount(rows, cols)
		if err != nil {
			return err
		}
		return addElements(count)
	}
	for _, shape := range [][2]int{
		{g.rRows, g.rCols},
		{g.barRows, g.barCols},
		{g.openingEntries, g.openingPCols},
	} {
		if err := addPacked(shape[0], shape[1]); err != nil {
			return 0, err
		}
	}
	if err := addElements(g.qRows * g.qWireCols); err != nil {
		return 0, err
	}
	if err := addElements(g.vWireElements); err != nil {
		return 0, err
	}
	for _, shape := range [][2]int{{g.openingEntries, g.tapeBytes}} {
		count, err := checkedCanonicalElementCount(shape[0], shape[1])
		if err != nil {
			return 0, err
		}
		if total > canonicalProofMaxBytes-count {
			return 0, errors.New("PIOP: canonical proof: fixed payload size overflow")
		}
		total += count
	}
	return total, nil
}
