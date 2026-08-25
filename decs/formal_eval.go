package decs

const formalEvaluationBackendScalar = "scalar-u64"

// ActiveFormalEvaluationBackend reports the dense DECS arithmetic backend.
func ActiveFormalEvaluationBackend() string {
	return ActiveLeafCommitBackend().FormalEvaluation
}

type formalEvalPlan struct {
	rowCount    int
	maxDeg      int
	nnz         int
	coeffs      []uint64
	rowOffsets  []int
	rowCoeffs   []uint64
	dotSafe     bool
	sparseTerms []formalEvalTerm
}

type formalEvalTerm struct {
	degree int
	row    int
	coeff  uint64
}

func newFormalEvalPlan(rows [][]uint64, q uint64) formalEvalPlan {
	rowCount := len(rows)
	rowDeg := make([]int, rowCount)
	for i := range rowDeg {
		rowDeg[i] = -1
	}
	maxDeg := -1
	nnz := 0
	for j, row := range rows {
		for d := len(row) - 1; d >= 0; d-- {
			c := row[d]
			if c >= q {
				c %= q
			}
			if c == 0 {
				continue
			}
			rowDeg[j] = d
			if d > maxDeg {
				maxDeg = d
			}
			break
		}
		for d := 0; d < len(row); d++ {
			c := row[d]
			if c >= q {
				c %= q
			}
			if c != 0 {
				nnz++
			}
		}
	}
	if maxDeg < 0 {
		maxDeg = 0
	}
	denseSlots := (maxDeg + 1) * rowCount
	rowSlots := 0
	for _, deg := range rowDeg {
		if deg >= 0 {
			rowSlots += deg + 1
		}
	}
	dotSafe := formalEvalDotSafe(maxDeg, q)
	useSparse := dotSafe && nnz*4 < denseSlots
	useRowMajor := dotSafe && !useSparse && rowSlots*4 < denseSlots*3
	var coeffs []uint64
	var rowOffsets []int
	var rowCoeffs []uint64
	if useRowMajor {
		rowOffsets = make([]int, rowCount+1)
		rowCoeffs = make([]uint64, 0, rowSlots)
	} else {
		coeffs = make([]uint64, (maxDeg+1)*rowCount)
	}
	var sparseTerms []formalEvalTerm
	if useSparse {
		sparseTerms = make([]formalEvalTerm, 0, nnz)
	}
	for j, row := range rows {
		limit := rowDeg[j]
		if limit < 0 {
			if useRowMajor {
				rowOffsets[j+1] = len(rowCoeffs)
			}
			continue
		}
		if useRowMajor {
			rowOffsets[j] = len(rowCoeffs)
			for d := 0; d <= limit; d++ {
				c := row[d]
				if c >= q {
					c %= q
				}
				rowCoeffs = append(rowCoeffs, c)
			}
			rowOffsets[j+1] = len(rowCoeffs)
			continue
		}
		for d := 0; d <= limit; d++ {
			c := row[d]
			if c >= q {
				c %= q
			}
			if c == 0 {
				continue
			}
			coeffs[d*rowCount+j] = c
			if useSparse {
				sparseTerms = append(sparseTerms, formalEvalTerm{degree: d, row: j, coeff: c})
			}
		}
	}
	return formalEvalPlan{
		rowCount:    rowCount,
		maxDeg:      maxDeg,
		nnz:         nnz,
		coeffs:      coeffs,
		rowOffsets:  rowOffsets,
		rowCoeffs:   rowCoeffs,
		dotSafe:     dotSafe,
		sparseTerms: sparseTerms,
	}
}

func formalEvalDotSafe(maxDeg int, q uint64) bool {
	if maxDeg < 0 || q <= 1 {
		return true
	}
	v := q - 1
	if v != 0 && v > ^uint64(0)/v {
		return false
	}
	term := v * v
	if term == 0 {
		return true
	}
	return uint64(maxDeg+1) <= ^uint64(0)/term
}

func (p formalEvalPlan) usesPowerEval() bool {
	return p.dotSafe
}

func computeFormalEvalPowers(powers []uint64, x uint64, red modReducer64) {
	if len(powers) == 0 {
		return
	}
	q := red.mod
	if x >= q {
		x %= q
	}
	powers[0] = 1 % q
	for i := 1; i < len(powers); i++ {
		powers[i] = red.mulReduced(powers[i-1], x)
	}
}

func (p formalEvalPlan) evalIntoPrepared(dst []uint64, x uint64, red modReducer64, powers []uint64) {
	if p.usesPowerEval() && len(powers) > p.maxDeg {
		p.evalIntoPowers(dst, red, powers)
		return
	}
	p.evalIntoHorner(dst, x, red)
}

func (p formalEvalPlan) evalIntoHorner(dst []uint64, x uint64, red modReducer64) {
	if p.rowCount == 0 {
		return
	}
	q := red.mod
	top := p.coeffs[p.maxDeg*p.rowCount : (p.maxDeg+1)*p.rowCount]
	copy(dst[:p.rowCount], top)
	for d := p.maxDeg - 1; d >= 0; d-- {
		row := p.coeffs[d*p.rowCount : (d+1)*p.rowCount]
		for j := 0; j < p.rowCount; j++ {
			dst[j] = addMod64Reduced(red.mulReduced(dst[j], x), row[j], q)
		}
	}
}

func (p formalEvalPlan) evalIntoPowers(dst []uint64, red modReducer64, powers []uint64) {
	if p.rowCount == 0 {
		return
	}
	if len(p.rowOffsets) == p.rowCount+1 {
		for j := 0; j < p.rowCount; j++ {
			acc := uint64(0)
			row := p.rowCoeffs[p.rowOffsets[j]:p.rowOffsets[j+1]]
			for d, c := range row {
				acc += c * powers[d]
			}
			dst[j] = red.reduceUint64(acc)
		}
		return
	}
	denseSlots := (p.maxDeg + 1) * p.rowCount
	if p.nnz == denseSlots && len(p.coeffs) > 0 && p.maxDeg <= 64 {
		p.evalDenseLowDegreeUint64Into(dst, red, powers)
		return
	}
	for j := 0; j < p.rowCount; j++ {
		dst[j] = 0
	}
	if len(p.sparseTerms) > 0 {
		for _, term := range p.sparseTerms {
			dst[term.row] += term.coeff * powers[term.degree]
		}
	} else {
		if p.nnz == denseSlots {
			for d := 0; d <= p.maxDeg; d++ {
				pow := powers[d]
				row := p.coeffs[d*p.rowCount : (d+1)*p.rowCount]
				for j := 0; j < p.rowCount; j++ {
					dst[j] += row[j] * pow
				}
			}
			for j := 0; j < p.rowCount; j++ {
				dst[j] = red.reduceUint64(dst[j])
			}
			return
		}
		for d := 0; d <= p.maxDeg; d++ {
			pow := powers[d]
			if pow == 0 {
				continue
			}
			row := p.coeffs[d*p.rowCount : (d+1)*p.rowCount]
			for j, c := range row {
				if c == 0 {
					continue
				}
				dst[j] += c * pow
			}
		}
	}
	for j := 0; j < p.rowCount; j++ {
		dst[j] = red.reduceUint64(dst[j])
	}
}

func (p formalEvalPlan) evalDenseLowDegreeUint64Into(dst []uint64, red modReducer64, powers []uint64) {
	rowCount := p.rowCount
	copy(dst[:rowCount], p.coeffs[:rowCount])
	for d := 1; d <= p.maxDeg; d++ {
		pow := powers[d]
		row := p.coeffs[d*rowCount : (d+1)*rowCount]
		j := 0
		limit := rowCount - rowCount%4
		for ; j < limit; j += 4 {
			dst[j] += row[j] * pow
			dst[j+1] += row[j+1] * pow
			dst[j+2] += row[j+2] * pow
			dst[j+3] += row[j+3] * pow
		}
		for ; j < rowCount; j++ {
			dst[j] += row[j] * pow
		}
	}
	j := 0
	limit := rowCount - rowCount%4
	for ; j < limit; j += 4 {
		dst[j] = red.reduceUint64(dst[j])
		dst[j+1] = red.reduceUint64(dst[j+1])
		dst[j+2] = red.reduceUint64(dst[j+2])
		dst[j+3] = red.reduceUint64(dst[j+3])
	}
	for ; j < rowCount; j++ {
		dst[j] = red.reduceUint64(dst[j])
	}
}

// Prover encapsulates the prover state for DECS.
