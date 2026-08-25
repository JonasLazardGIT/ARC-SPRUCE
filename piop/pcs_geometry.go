package piop

import (
	"fmt"
	"io"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const (
	pcsGeometryKindLiteralRows      = "literal-rows"
	pcsGeometryKindSmallFieldMatrix = "smallfield_matrix"

	pcsGeometrySmallFieldSourceLiteralRows = "literal_row_heads"
)

// pcsGeometry describes the committed PCS row geometry independently of the
// statement-facing witness packing width s = NCols.
type pcsGeometry struct {
	Kind                string
	SmallFieldSource    string
	WitnessPackingCols  int
	PCSNCols            int
	Theta               int
	Ell                 int
	BlockCount          int
	LogicalWitnessPolys int
	WitnessRows         int
	ReplayWitnessRows   int
	MaskRows            int
	ShortnessTailOffset int
	ShortnessTailRows   int
	OracleLayout        lvcs.OracleLayout
}

type builtPCSRows struct {
	RowInputs     []lvcs.RowInput
	WitnessCount  int
	MaskRowOffset int
	MaskRowCount  int
	pcsGeometry   pcsGeometry
}

func buildSmallFieldPCSRowsFromLiteralInputs(
	ringQ *ring.Ring,
	omegaWitness []uint64,
	pcsNCols int,
	ell int,
	K *kf.Field,
	omegaS1 kf.Elem,
	logicalRows []lvcs.RowInput,
	maskPolysK []*kPoly,
	maskDegreeBound int,
	random io.Reader,
) (*builtPCSRows, error) {
	return buildSmallFieldPCSRowsFromLiteralInputsCore(
		ringQ, omegaWitness, pcsNCols, ell, K, omegaS1, logicalRows,
		maskPolysK, maskDegreeBound, random,
	)
}

func buildSmallFieldPCSRowsFromLiteralInputsCore(
	ringQ *ring.Ring,
	omegaWitness []uint64,
	pcsNCols int,
	ell int,
	K *kf.Field,
	omegaS1 kf.Elem,
	logicalRows []lvcs.RowInput,
	maskPolysK []*kPoly,
	maskDegreeBound int,
	random io.Reader,
) (*builtPCSRows, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if K == nil {
		return nil, fmt.Errorf("nil K field")
	}
	if pcsNCols <= 0 {
		return nil, fmt.Errorf("invalid pcs ncols=%d", pcsNCols)
	}
	if len(omegaWitness) == 0 {
		return nil, fmt.Errorf("empty witness omega")
	}
	if len(logicalRows) == 0 {
		return nil, fmt.Errorf("empty logical row set")
	}
	witnessRows, err := buildSmallFieldWitnessRowsFromLiteralInputsRandomized(ringQ, omegaWitness, pcsNCols, K, omegaS1, logicalRows, random)
	if err != nil {
		return nil, err
	}
	maskRows, _, err := buildSmallFieldMaskLayerRows(K, maskPolysK, pcsNCols, maskDegreeBound, random)
	if err != nil {
		return nil, err
	}
	if len(maskRows) == 0 {
		return nil, fmt.Errorf("empty small-field PCS mask rows")
	}
	rowInputs := make([]lvcs.RowInput, 0, len(witnessRows)+len(maskRows))
	for i := range witnessRows {
		rowInputs = append(rowInputs, lvcs.RowInput{Head: append([]uint64(nil), witnessRows[i]...)})
	}
	maskRowOffset := len(rowInputs)
	for i := range maskRows {
		rowInputs = append(rowInputs, lvcs.RowInput{Head: append([]uint64(nil), maskRows[i]...)})
	}
	blocks := ceilDiv(len(logicalRows), pcsNCols)
	if blocks <= 0 {
		blocks = 1
	}
	return &builtPCSRows{
		RowInputs:     rowInputs,
		WitnessCount:  maskRowOffset,
		MaskRowOffset: maskRowOffset,
		MaskRowCount:  len(maskRows),
		pcsGeometry: pcsGeometry{
			Kind:                pcsGeometryKindSmallFieldMatrix,
			SmallFieldSource:    pcsGeometrySmallFieldSourceLiteralRows,
			WitnessPackingCols:  len(omegaWitness),
			PCSNCols:            pcsNCols,
			Theta:               K.Theta,
			Ell:                 ell,
			BlockCount:          blocks,
			LogicalWitnessPolys: len(logicalRows),
			WitnessRows:         maskRowOffset,
			ReplayWitnessRows:   len(witnessRows),
			MaskRows:            len(maskRows),
			OracleLayout: lvcs.OracleLayout{
				Witness: lvcs.LayoutSegment{Offset: 0, Count: maskRowOffset},
				Mask:    lvcs.LayoutSegment{Offset: maskRowOffset, Count: len(maskRows)},
			},
		},
	}, nil
}
