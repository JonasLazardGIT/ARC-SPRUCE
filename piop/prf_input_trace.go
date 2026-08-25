package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const (
	prfInputTracePackWidth      = 32
	prfInputTraceSBoxInputs     = 179
	prfInputTraceBridgeMatrices = 0
)

// prfInputTraceLayout is trusted, reconstructible layout data for the retained
// relation. It contains no duplicated key, nonce, checkpoint-output, or
// randomized bridge-matrix values. Four Boolean nonce bits replace four uniquely
// derivable terminal-tag-state lanes.
type prfInputTraceLayout struct {
	StartRow       int
	PackWidth      int
	PackedRows     int
	LogicalScalars int
	PaddingScalars int
	SBoxInputSlots []coeffSlot
	NonceBits      [4]coeffSlot
	FinalTagSlots  []coeffSlot
	FinalTagLanes  []int
	BridgeMatrices int
}

func clonePRFInputTraceLayout(src *prfInputTraceLayout) *prfInputTraceLayout {
	if src == nil {
		return nil
	}
	out := *src
	out.SBoxInputSlots = cloneCoeffSlots(src.SBoxInputSlots)
	out.FinalTagSlots = cloneCoeffSlots(src.FinalTagSlots)
	if len(src.FinalTagLanes) > 0 {
		out.FinalTagLanes = append([]int(nil), src.FinalTagLanes...)
	}
	return &out
}

func validatePRFInputTraceLayout(layout *prfInputTraceLayout, tagCount, witnessRows int) error {
	if layout == nil {
		return fmt.Errorf("nil PRF input-trace retained layout")
	}
	if layout.StartRow < 0 || layout.PackWidth != prfInputTracePackWidth {
		return fmt.Errorf("invalid PRF input-trace row/width=%d/%d", layout.StartRow, layout.PackWidth)
	}
	if len(layout.SBoxInputSlots) != prfInputTraceSBoxInputs {
		return fmt.Errorf("PRF input-trace S-box slots=%d want %d", len(layout.SBoxInputSlots), prfInputTraceSBoxInputs)
	}
	bitCount := len(layout.NonceBits)
	if tagCount < bitCount || len(layout.FinalTagSlots) != tagCount-bitCount {
		return fmt.Errorf("PRF input-trace final-tag slots=%d want %d", len(layout.FinalTagSlots), tagCount-bitCount)
	}
	if len(layout.FinalTagLanes) != len(layout.FinalTagSlots) {
		return fmt.Errorf("PRF input-trace final-tag lane map=%d want %d", len(layout.FinalTagLanes), len(layout.FinalTagSlots))
	}
	for i, lane := range layout.FinalTagLanes {
		if want := i + bitCount; lane != want || lane >= tagCount {
			return fmt.Errorf("PRF input-trace final-tag lane[%d]=%d want %d", i, lane, want)
		}
	}
	wantLogical := len(layout.SBoxInputSlots) + bitCount + len(layout.FinalTagSlots)
	wantRows := (wantLogical + layout.PackWidth - 1) / layout.PackWidth
	if layout.LogicalScalars != wantLogical || layout.PackedRows != wantRows {
		return fmt.Errorf("PRF input-trace logical/rows=%d/%d want %d/%d", layout.LogicalScalars, layout.PackedRows, wantLogical, wantRows)
	}
	if layout.PaddingScalars != wantRows*layout.PackWidth-wantLogical {
		return fmt.Errorf("PRF input-trace padding=%d want %d", layout.PaddingScalars, wantRows*layout.PackWidth-wantLogical)
	}
	if layout.BridgeMatrices != prfInputTraceBridgeMatrices {
		return fmt.Errorf("PRF input-trace bridge matrices=%d want zero", layout.BridgeMatrices)
	}
	if witnessRows >= 0 && layout.StartRow+layout.PackedRows > witnessRows {
		return fmt.Errorf("PRF input-trace rows [%d,%d) exceed witness rows=%d", layout.StartRow, layout.StartRow+layout.PackedRows, witnessRows)
	}
	seen := make(map[coeffSlot]struct{}, wantLogical)
	checkSlot := func(kind string, slot coeffSlot) error {
		if slot.Row < layout.StartRow || slot.Row >= layout.StartRow+layout.PackedRows {
			return fmt.Errorf("%s slot row=%d outside [%d,%d)", kind, slot.Row, layout.StartRow, layout.StartRow+layout.PackedRows)
		}
		if slot.Coeff < 0 || slot.Coeff >= layout.PackWidth {
			return fmt.Errorf("%s slot coeff=%d outside [0,%d)", kind, slot.Coeff, layout.PackWidth)
		}
		if _, ok := seen[slot]; ok {
			return fmt.Errorf("duplicate %s slot %+v", kind, slot)
		}
		seen[slot] = struct{}{}
		return nil
	}
	for _, slot := range layout.SBoxInputSlots {
		if err := checkSlot("S-box input", slot); err != nil {
			return err
		}
	}
	for _, slot := range layout.NonceBits {
		if err := checkSlot("nonce bit", slot); err != nil {
			return err
		}
	}
	for _, slot := range layout.FinalTagSlots {
		if err := checkSlot("final tag", slot); err != nil {
			return err
		}
	}
	return nil
}

type packedPRFInputTrace struct {
	// Rows retain the canonical Omega head next to the interpolated polynomial.
	// The strict showing builder passes this material directly to its RowInput
	// constructor, avoiding a second polynomial evaluation merely to recover the
	// same six heads. Opaque LVCS provenance still independently authenticates
	// every retained head before it can enter the exact-Omega fast path.
	Rows   []intGenISISRowMaterial
	Layout *prfInputTraceLayout
}

// packCanonicalPRFInputTraceRows packs exactly the independently necessary
// retained PRF payload. Tag-10 gives 179+4+(10-4)=189 scalars and tag-13 gives
// 179+4+(13-4)=192; either occupies six 32-column rows. Terminal state lanes
// 0..3 are substituted directly into feed-forward, freeing exactly the four
// positions needed by the authenticated nonce bits.
//
// The showing builder and verifier layout reconstruction both use this exact
// order. A single canonical packing prevents retained checkpoints, duplicated
// keys, or bridge matrices from acquiring another witness representation.
func packCanonicalPRFInputTraceRows(
	ringQ *ring.Ring,
	startRow int,
	trace *prf.InputTrace,
	hiddenBits [4]prf.Elem,
	makeRowFromHead func([]uint64) *ring.Poly,
) (*packedPRFInputTrace, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if startRow < 0 {
		return nil, fmt.Errorf("invalid PRF input-trace start row %d", startRow)
	}
	if trace == nil {
		return nil, fmt.Errorf("nil PRF input-trace witness")
	}
	if len(trace.SBoxInputs) != prfInputTraceSBoxInputs {
		return nil, fmt.Errorf("PRF input-trace S-box inputs=%d want %d", len(trace.SBoxInputs), prfInputTraceSBoxInputs)
	}
	if !prf.IsRetainedTagElementCount(len(trace.FinalTagState)) {
		return nil, fmt.Errorf("PRF input-trace tag width=%d is not retained", len(trace.FinalTagState))
	}
	if makeRowFromHead == nil {
		return nil, fmt.Errorf("nil PRF input-trace row builder")
	}
	q := ringQ.Modulus[0]
	layout := &prfInputTraceLayout{
		StartRow:       startRow,
		PackWidth:      prfInputTracePackWidth,
		BridgeMatrices: prfInputTraceBridgeMatrices,
		SBoxInputSlots: make([]coeffSlot, 0, len(trace.SBoxInputs)),
		FinalTagSlots:  make([]coeffSlot, 0, len(trace.FinalTagState)-len(hiddenBits)),
		FinalTagLanes:  make([]int, 0, len(trace.FinalTagState)-len(hiddenBits)),
	}
	rows := make([]intGenISISRowMaterial, 0, 6)
	head := make([]uint64, prfInputTracePackWidth)
	used := 0
	flush := func() {
		if used == 0 {
			return
		}
		canonicalHead := append([]uint64(nil), head...)
		rows = append(rows, intGenISISRowMaterial{
			Poly: makeRowFromHead(append([]uint64(nil), canonicalHead...)),
			Head: canonicalHead,
		})
		for i := range head {
			head[i] = 0
		}
		used = 0
	}
	appendScalar := func(value prf.Elem) (coeffSlot, error) {
		if uint64(value) >= q {
			return coeffSlot{}, fmt.Errorf("noncanonical PRF input-trace scalar %d modulo %d", value, q)
		}
		slot := coeffSlot{Row: startRow + len(rows), Coeff: used}
		head[used] = uint64(value)
		used++
		if used == len(head) {
			flush()
		}
		return slot, nil
	}
	for i := range trace.SBoxInputs {
		slot, err := appendScalar(trace.SBoxInputs[i].Input)
		if err != nil {
			return nil, fmt.Errorf("s-box input %d: %w", i, err)
		}
		layout.SBoxInputSlots = append(layout.SBoxInputSlots, slot)
	}
	for i, bit := range hiddenBits {
		if bit > 1 {
			return nil, fmt.Errorf("nonce bit %d=%d is not Boolean", i, bit)
		}
		slot, err := appendScalar(bit)
		if err != nil {
			return nil, fmt.Errorf("nonce bit %d: %w", i, err)
		}
		layout.NonceBits[i] = slot
	}
	for i := len(hiddenBits); i < len(trace.FinalTagState); i++ {
		value := trace.FinalTagState[i]
		slot, err := appendScalar(value)
		if err != nil {
			return nil, fmt.Errorf("final tag lane %d: %w", i, err)
		}
		layout.FinalTagSlots = append(layout.FinalTagSlots, slot)
		layout.FinalTagLanes = append(layout.FinalTagLanes, i)
	}
	flush()
	layout.PackedRows = len(rows)
	layout.LogicalScalars = len(trace.SBoxInputs) + len(hiddenBits) + len(layout.FinalTagSlots)
	layout.PaddingScalars = layout.PackedRows*layout.PackWidth - layout.LogicalScalars
	if err := validatePRFInputTraceLayout(layout, len(trace.FinalTagState), startRow+len(rows)); err != nil {
		return nil, err
	}
	return &packedPRFInputTrace{Rows: rows, Layout: layout}, nil
}

type ternarySourceCarrierLayout struct {
	SourceRows       int
	CarrierRows      int
	PackWidth        int
	DecodeDegree     int
	MembershipDegree int
}

// packTernarySourceRows packs the concatenated mu_sig/x0/x1 source views
// two per carrier and returns no raw duplicate rows.  For the target N=1024,
// NCols=32 layout, 96 source rows become 48 carrier rows.
func packTernarySourceRows(
	ringQ *ring.Ring,
	omega []uint64,
	sourceRows []intGenISISRowMaterial,
	interp *omegaInterpolationPlan,
	makeRowFromHead func([]uint64) *ring.Poly,
) ([]intGenISISRowMaterial, ternarySourceCarrierLayout, error) {
	if len(sourceRows) == 0 || len(sourceRows)%ternaryCarrierPackWidth != 0 {
		return nil, ternarySourceCarrierLayout{}, fmt.Errorf("retained ternary source rows=%d must be a positive multiple of two", len(sourceRows))
	}
	rows, err := intGenISISBuildTernaryCarrierRowMaterials(ringQ, omega, sourceRows, ternaryCarrierPackWidth, interp, makeRowFromHead, "mu_sig/x0/x1 retained")
	if err != nil {
		return nil, ternarySourceCarrierLayout{}, err
	}
	layout := ternarySourceCarrierLayout{
		SourceRows:       len(sourceRows),
		CarrierRows:      len(rows),
		PackWidth:        ternaryCarrierPackWidth,
		DecodeDegree:     ternaryCarrierAlphabet - 1,
		MembershipDegree: ternaryCarrierAlphabet,
	}
	if layout.CarrierRows*layout.PackWidth != layout.SourceRows {
		return nil, ternarySourceCarrierLayout{}, fmt.Errorf("retained ternary carrier geometry rows/width/source=%d/%d/%d", layout.CarrierRows, layout.PackWidth, layout.SourceRows)
	}
	return rows, layout, nil
}
