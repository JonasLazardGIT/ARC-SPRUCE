package piop

// witnessGeometrySnapshot reports the exact one-root small-field witness
// geometry. This is intentionally separate from replay-family reporting:
// replay rows and actual witness polynomials are not the same object.
type witnessGeometrySnapshot struct {
	RingDegree                 int     `json:"ring_degree"`
	WitnessSupportCols         int     `json:"witness_support_cols"`
	CommittedCols              int     `json:"committed_cols"`
	LeafCount                  int     `json:"leaf_count"`
	ActualWitnessPolys         int     `json:"actual_witness_polys"`
	ActualPostSignWitnessPolys int     `json:"actual_post_sign_witness_polys"`
	ActualPRFWitnessPolys      int     `json:"actual_prf_witness_polys"`
	PRFLogicalScalars          int     `json:"prf_logical_scalars"`
	PRFPaddingScalars          int     `json:"prf_padding_scalars"`
	ReplayPostSignRows         int     `json:"replay_post_sign_rows"`
	ReplayPRFRows              int     `json:"replay_prf_rows"`
	PCSBlockCount              int     `json:"pcs_block_count"`
	RowsPerBlock               int     `json:"rows_per_block"`
	WitnessRowsCommitted       int     `json:"witness_rows_committed"`
	MaskRowsCommitted          int     `json:"mask_rows_committed"`
	TotalRowsCommitted         int     `json:"total_rows_committed"`
	BlockCapacity              int     `json:"block_capacity"`
	FinalBlockSlack            int     `json:"final_block_slack"`
	PostSignPrefixSlack        int     `json:"post_sign_prefix_slack"`
	OccupancyPct               float64 `json:"occupancy_pct"`
	ReplayToWitnessExpansion   float64 `json:"replay_to_witness_expansion"`
}

func replayPostSignRowCount(layout rowLayout, witnessCount int) int {
	if witnessCount > 0 {
		return witnessCount
	}
	return layout.SigCount
}

func slackFor(count, width int) int {
	if count <= 0 || width <= 0 {
		return 0
	}
	return ceilDiv(count, width)*width - count
}

// buildWitnessGeometrySnapshotFromLayout derives the exact one-root witness
// geometry from the actual row builder output plus the small-field block
// formula. Under smallfield_matrix, row order within a fixed witness set
// does not change block count or committed witness rows; only total witness
// polynomial count and the chosen widths do.
func buildWitnessGeometrySnapshotFromLayout(
	layout rowLayout,
	pcsGeometry pcsGeometry,
	witnessCount int,
	maskRowsCommitted int,
	witnessSupportCols int,
	committedCols int,
	leafCount int,
	theta int,
) witnessGeometrySnapshot {
	out := witnessGeometrySnapshot{
		RingDegree:         layout.RingDegree,
		WitnessSupportCols: witnessSupportCols,
		CommittedCols:      committedCols,
		LeafCount:          leafCount,
	}
	actualWitness := witnessCount
	if pcsGeometry.LogicalWitnessPolys > 0 {
		actualWitness = pcsGeometry.LogicalWitnessPolys
	}
	if actualWitness < 0 {
		actualWitness = 0
	}
	prfWitness, prfLogical, prfPadding := 0, 0, 0
	if showing := layout.IntGenISISShowing; showing != nil {
		prfWitness = showing.PRFInputTraceRows
		prfLogical = showing.PRFInputTraceLogical
		prfPadding = showing.PRFInputTracePadding
	}
	if prfWitness < 0 {
		prfWitness = 0
	}
	if prfWitness > actualWitness {
		prfWitness = actualWitness
	}
	postSignWitness := actualWitness - prfWitness
	if postSignWitness < 0 {
		postSignWitness = 0
	}
	blockCount := 0
	if pcsGeometry.BlockCount > 0 {
		blockCount = pcsGeometry.BlockCount
	} else if committedCols > 0 {
		blockCount = ceilDiv(actualWitness, committedCols)
	}
	rowsPerBlock := 0
	if theta > 1 && witnessSupportCols > 0 {
		rowsPerBlock = witnessSupportCols + theta
	}
	witnessRowsCommitted := 0
	if pcsGeometry.WitnessRows > 0 {
		witnessRowsCommitted = pcsGeometry.WitnessRows
	} else if blockCount > 0 && rowsPerBlock > 0 {
		witnessRowsCommitted = blockCount * rowsPerBlock
	} else {
		witnessRowsCommitted = actualWitness
	}
	maskRows := maskRowsCommitted
	if pcsGeometry.MaskRows > 0 {
		maskRows = pcsGeometry.MaskRows
	}
	blockCapacity := 0
	if blockCount > 0 && committedCols > 0 {
		blockCapacity = blockCount * committedCols
	}
	out.ActualWitnessPolys = actualWitness
	out.ActualPostSignWitnessPolys = postSignWitness
	out.ActualPRFWitnessPolys = prfWitness
	out.PRFLogicalScalars = prfLogical
	out.PRFPaddingScalars = prfPadding
	out.ReplayPostSignRows = replayPostSignRowCount(layout, postSignWitness)
	out.ReplayPRFRows = prfWitness
	out.PCSBlockCount = blockCount
	out.RowsPerBlock = rowsPerBlock
	out.WitnessRowsCommitted = witnessRowsCommitted
	out.MaskRowsCommitted = maskRows
	out.TotalRowsCommitted = witnessRowsCommitted + maskRows
	out.BlockCapacity = blockCapacity
	out.FinalBlockSlack = slackFor(actualWitness, committedCols)
	out.PostSignPrefixSlack = slackFor(postSignWitness, committedCols)
	if blockCapacity > 0 {
		out.OccupancyPct = 100.0 * float64(actualWitness) / float64(blockCapacity)
	}
	if prfWitness > 0 {
		out.ReplayToWitnessExpansion = 1
	}
	return out
}

// buildWitnessGeometrySnapshotFromProof derives the exact one-root witness
// geometry for a built proof.
func buildWitnessGeometrySnapshotFromProof(proof *Proof) witnessGeometrySnapshot {
	if proof == nil {
		return witnessGeometrySnapshot{}
	}
	committedCols := proof.PCSNColsUsed
	out := buildWitnessGeometrySnapshotFromLayout(
		proof.rowLayout,
		proof.pcsGeometry,
		proof.MaskRowOffset,
		proof.MaskRowCount,
		proof.NColsUsed,
		committedCols,
		proof.NLeavesUsed,
		proof.Theta,
	)
	out.RingDegree = proof.RingDegree
	return out
}
