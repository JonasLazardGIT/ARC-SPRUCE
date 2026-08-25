package decs

import (
	"fmt"
)

// BuildResponsePolynomials computes R_k(X) = M_k(X) + Σ_j Γ[k][j]·P_j(X).
func (pr *Prover) BuildResponsePolynomials(gamma [][]uint64) ([][]uint64, error) {
	if err := pr.validateResponseInputs(gamma); err != nil {
		return nil, err
	}
	q := pr.ringQ.Modulus[0]
	r := len(pr.pFormal)
	responses := make([][]uint64, pr.params.Eta)
	for k := 0; k < pr.params.Eta; k++ {
		acc := append([]uint64(nil), pr.mFormal[k]...)
		for j := 0; j < r; j++ {
			coefficient := gamma[k][j]
			if coefficient == 0 {
				continue
			}
			acc = addScaledFormalInto(acc, pr.pFormal[j], coefficient, q)
		}
		responses[k] = trimCanonicalFormalInPlace(acc)
	}
	pr.rFormal = responses
	return cloneFormalRows(pr.rFormal), nil
}

func (pr *Prover) validateResponseInputs(gamma [][]uint64) error {
	if pr == nil || pr.ringQ == nil || len(pr.ringQ.Modulus) != 1 {
		return fmt.Errorf("decs: response construction requires a configured prover")
	}
	if pr.mt == nil || len(pr.rootHash) != pr.params.HashBytes {
		return fmt.Errorf("decs: response construction requires a completed commitment")
	}
	q := pr.ringQ.Modulus[0]
	rowCount := len(pr.pFormal)
	if rowCount <= 0 || len(pr.mFormal) != pr.params.Eta {
		return fmt.Errorf("decs: formal row counts P=%d M=%d want P>0 M=%d", rowCount, len(pr.mFormal), pr.params.Eta)
	}
	if err := validateCanonicalFormalRows("P", pr.pFormal, pr.params.Degree, q); err != nil {
		return err
	}
	if err := validateCanonicalFormalRows("M", pr.mFormal, pr.params.Degree, q); err != nil {
		return err
	}
	if len(gamma) != pr.params.Eta {
		return fmt.Errorf("decs: Gamma row count=%d want=%d", len(gamma), pr.params.Eta)
	}
	for rowIndex, row := range gamma {
		if len(row) != rowCount {
			return fmt.Errorf("decs: Gamma row[%d] width=%d want=%d", rowIndex, len(row), rowCount)
		}
		for columnIndex, value := range row {
			if value >= q {
				return fmt.Errorf("decs: Gamma[%d][%d]=%d is not canonical modulo %d", rowIndex, columnIndex, value, q)
			}
		}
	}
	return nil
}

func validateCanonicalFormalRows(name string, rows [][]uint64, degree int, modulus uint64) error {
	for rowIndex, row := range rows {
		if len(row) == 0 || len(row)-1 > degree {
			return fmt.Errorf("decs: %s row[%d] coefficient count=%d exceeds degree=%d", name, rowIndex, len(row), degree)
		}
		for coefficientIndex, value := range row {
			if value >= modulus {
				return fmt.Errorf("decs: %s row[%d] coefficient[%d]=%d is not canonical modulo %d", name, rowIndex, coefficientIndex, value, modulus)
			}
		}
	}
	return nil
}

// EvalOpen opens distinct challenged leaves from a commitment. Exactly
// one independently sampled tape is copied for each index; no seed or other
// state capable of reconstructing unopened tapes is returned.
func (pr *Prover) EvalOpen(E []int) (*DECSOpening, error) {
	if pr == nil {
		return nil, fmt.Errorf("decs: EvalOpen requires a completed commitment")
	}
	if pr.mt == nil || len(pr.rootHash) == 0 {
		return nil, fmt.Errorf("decs: EvalOpen called before commitment")
	}
	tapeBytes, err := configuredTapeBytes(pr.params)
	if err != nil {
		return nil, err
	}
	if len(pr.tapes) != pr.nLeaves*tapeBytes {
		return nil, fmt.Errorf("decs: private tapes unavailable or malformed")
	}
	if len(E) == 0 {
		return nil, fmt.Errorf("decs: opening index set is empty")
	}
	previous := -1
	for _, idx := range E {
		if idx < 0 || idx >= pr.nLeaves {
			return nil, fmt.Errorf("decs: opening index %d outside [0,%d)", idx, pr.nLeaves)
		}
		if idx <= previous {
			return nil, fmt.Errorf("decs: opening indices are not strictly increasing at %d", idx)
		}
		previous = idx
	}

	r := pr.rowCount()
	open := &DECSOpening{
		Role:      pr.commitmentContext.Role,
		Indices:   append([]int(nil), E...),
		Pvals:     make([][]uint64, len(E)),
		Mvals:     make([][]uint64, len(E)),
		Tapes:     make([][]byte, len(E)),
		TapeBytes: tapeBytes,
		R:         r,
		Eta:       pr.params.Eta,
	}
	for t, idx := range E {
		open.Pvals[t] = make([]uint64, r)
		for j := 0; j < r; j++ {
			open.Pvals[t][j] = pr.evalP(idx, j)
		}
		open.Mvals[t] = make([]uint64, pr.params.Eta)
		for k := 0; k < pr.params.Eta; k++ {
			open.Mvals[t][k] = pr.evalM(idx, k)
		}
		open.Tapes[t] = append([]byte(nil), pr.tapeAt(idx)...)
	}
	positions, err := MerkleFrontierPositions(E, pr.nLeaves)
	if err != nil {
		return nil, err
	}
	open.Nodes = make([][]byte, len(positions))
	for i, position := range positions {
		node, nodeErr := pr.mt.exactNodeHash(position)
		if nodeErr != nil {
			return nil, nodeErr
		}
		open.Nodes[i] = node
	}
	return open, nil
}

func (pr *Prover) evalP(idx, j int) uint64 {
	q := pr.ringQ.Modulus[0]
	x := pr.points[idx] % q
	return evalPoly(pr.pFormal[j], x, q)
}

func (pr *Prover) evalM(idx, k int) uint64 {
	q := pr.ringQ.Modulus[0]
	x := pr.points[idx] % q
	return evalPoly(pr.mFormal[k], x, q)
}

func validateProverParams(params Params) error {
	if params.Degree < 0 {
		return fmt.Errorf("decs: invalid degree parameter")
	}
	if !IsSupportedHashBytes(params.HashBytes) {
		return fmt.Errorf("decs: invalid HashBytes (supported: %s)", supportedHashBytesList())
	}
	if !IsSupportedTapeBytes(params.TapeBytes) {
		return fmt.Errorf("decs: invalid TapeBytes (supported: %s)", supportedTapeBytesList())
	}
	return nil
}

func (pr *Prover) rootHashCopy() []byte {
	if pr == nil {
		return nil
	}
	return append([]byte(nil), pr.rootHash...)
}

func (pr *Prover) rowCount() int {
	return len(pr.pFormal)
}

// BindMaskPolynomials validates and copies the prover-private mask rows before
// commitment. The caller cannot subsequently mutate the prover through its
// input slices.
func (pr *Prover) BindMaskPolynomials(rows [][]uint64) error {
	if pr == nil || pr.ringQ == nil || len(pr.ringQ.Modulus) != 1 {
		return fmt.Errorf("decs: mask binding requires a configured prover")
	}
	if pr.mt != nil || len(pr.rootHash) != 0 || len(pr.tapes) != 0 {
		return fmt.Errorf("decs: mask polynomials cannot change after commitment")
	}
	if len(rows) != pr.params.Eta {
		return fmt.Errorf("decs: formal mask polynomial count=%d want=%d", len(rows), pr.params.Eta)
	}
	q := pr.ringQ.Modulus[0]
	if err := ValidateFormalRowsDegree(rows, pr.params.Degree, q); err != nil {
		return fmt.Errorf("decs: formal mask rows: %w", err)
	}
	pr.mFormal = normalizeFormalRows(rows, q)
	return nil
}

func normalizeFormalRows(rows [][]uint64, q uint64) [][]uint64 {
	out := make([][]uint64, len(rows))
	for i := range rows {
		copied := append([]uint64(nil), rows[i]...)
		out[i] = trimFormalInPlace(copied, q)
	}
	return out
}

func trimFormalInPlace(coeffs []uint64, q uint64) []uint64 {
	if len(coeffs) == 0 {
		return []uint64{0}
	}
	last := -1
	for i := len(coeffs) - 1; i >= 0; i-- {
		v := coeffs[i]
		if v >= q {
			v %= q
			coeffs[i] = v
		}
		if last < 0 && v != 0 {
			last = i
		}
	}
	if last < 0 {
		coeffs[0] = 0
		return coeffs[:1]
	}
	for last > 0 && coeffs[last] == 0 {
		last--
	}
	return coeffs[:last+1]
}

func trimCanonicalFormalInPlace(coeffs []uint64) []uint64 {
	last := len(coeffs) - 1
	for last > 0 && coeffs[last] == 0 {
		last--
	}
	return coeffs[:last+1]
}

func cloneFormalRows(rows [][]uint64) [][]uint64 {
	out := make([][]uint64, len(rows))
	for i := range rows {
		out[i] = append([]uint64(nil), rows[i]...)
	}
	return out
}

func addScaledFormalInto(dst []uint64, src []uint64, scale, q uint64) []uint64 {
	if len(src) == 0 || scale == 0 {
		return dst
	}
	if len(dst) < len(src) {
		grown := make([]uint64, len(src))
		copy(grown, dst)
		dst = grown
	}
	for i := range src {
		v := src[i]
		if v == 0 {
			continue
		}
		term := mulMod64Reduced(v, scale, q)
		dst[i] = addMod64Reduced(dst[i], term, q)
	}
	return dst
}
