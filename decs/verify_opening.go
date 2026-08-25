package decs

import (
	"fmt"
)

func (v *Verifier) verifyEvalFormalHash(rootHash []byte, gamma [][]uint64, rRows [][]uint64, open *DECSOpening) error {
	if v == nil {
		return fmt.Errorf("decs: verifier context is not configured")
	}
	if err := v.context.Validate(); err != nil {
		return err
	}
	if len(rootHash) != v.params.HashBytes {
		return fmt.Errorf("decs: root width=%d want=%d", len(rootHash), v.params.HashBytes)
	}
	tapeBytes, err := configuredTapeBytes(v.params)
	if err != nil {
		return err
	}
	if err := validateOpening(v.context, open, tapeBytes); err != nil {
		return err
	}
	if open.R != v.r || open.Eta != v.params.Eta {
		return fmt.Errorf("decs: opening dimensions R=%d Eta=%d want R=%d Eta=%d", open.R, open.Eta, v.r, v.params.Eta)
	}
	view, err := NewOpeningView(open)
	if err != nil {
		return fmt.Errorf("decs: invalid opening residues: %w", err)
	}
	authentication, err := newOpeningAuthenticationView(open, view.EntryCount())
	if err != nil {
		return fmt.Errorf("decs: invalid opening authentication: %w", err)
	}
	if openingPRequiresReconstruction(open) {
		if len(open.Pvals) != open.EntryCount() {
			return fmt.Errorf("decs: compressed P values were not reconstructed")
		}
		for i := range open.Pvals {
			if len(open.Pvals[i]) != v.r {
				return fmt.Errorf("decs: reconstructed P row width mismatch")
			}
		}
	}
	if openingMRequiresReconstruction(open) {
		if len(open.Mvals) != open.EntryCount() {
			return fmt.Errorf("decs: compressed M values were not reconstructed")
		}
		for i := range open.Mvals {
			if len(open.Mvals[i]) != v.params.Eta {
				return fmt.Errorf("decs: reconstructed M row width mismatch")
			}
		}
	}
	n := view.EntryCount()
	if view.PColumns() != v.r || view.MColumns() != v.params.Eta {
		return fmt.Errorf("decs: opening residue columns P=%d M=%d want P=%d M=%d", view.PColumns(), view.MColumns(), v.r, v.params.Eta)
	}
	if len(gamma) != v.params.Eta || len(rRows) != v.params.Eta {
		return fmt.Errorf("decs: gamma/R row count mismatch")
	}
	mod := v.ringQ.Modulus[0]
	for k := 0; k < v.params.Eta; k++ {
		if len(gamma[k]) != v.r {
			return fmt.Errorf("decs: gamma row width mismatch")
		}
		for _, value := range gamma[k] {
			if value >= mod {
				return fmt.Errorf("decs: non-canonical gamma value")
			}
		}
		for _, value := range rRows[k] {
			if value >= mod {
				return fmt.Errorf("decs: non-canonical R coefficient")
			}
		}
	}

	seen := make(map[int]struct{}, n)
	frontierLeafHashes := make([][]byte, n)
	for t := 0; t < n; t++ {
		idx, ok := view.Index(t)
		if !ok {
			return fmt.Errorf("decs: missing opening index at position %d", t)
		}
		if idx < 0 || idx >= v.nLeaves {
			return fmt.Errorf("decs: index %d outside domain", idx)
		}
		if _, duplicate := seen[idx]; duplicate {
			return fmt.Errorf("decs: duplicate opening index %d", idx)
		}
		seen[idx] = struct{}{}
		pvals := make([]uint64, v.r)
		for j := 0; j < v.r; j++ {
			value, ok := view.P(t, j)
			if !ok {
				return fmt.Errorf("decs: missing P value at (%d,%d)", t, j)
			}
			pvals[j] = value
			if pvals[j] >= mod {
				return fmt.Errorf("decs: non-canonical P value")
			}
		}
		mvals := make([]uint64, v.params.Eta)
		for k := 0; k < v.params.Eta; k++ {
			value, ok := view.M(t, k)
			if !ok {
				return fmt.Errorf("decs: missing M value at (%d,%d)", t, k)
			}
			mvals[k] = value
			if mvals[k] >= mod {
				return fmt.Errorf("decs: non-canonical M value")
			}
		}
		if t >= len(authentication.tapes) {
			return fmt.Errorf("decs: missing tape at opening position %d", t)
		}
		leafHash, err := hashLeaf(v.context, uint64(idx), v.points[idx], mod, pvals, mvals, authentication.tapes[t], v.params.HashBytes)
		if err != nil {
			return err
		}
		frontierLeafHashes[t] = leafHash
		x := v.points[idx] % mod
		for k := 0; k < v.params.Eta; k++ {
			lhs := evalPoly(rRows[k], x, mod)
			rhs := mvals[k]
			for j := 0; j < v.r; j++ {
				rhs = addMod64(rhs, mulMod64(pvals[j], gamma[k][j], mod), mod)
			}
			if lhs != rhs {
				return fmt.Errorf("decs: low-degree relation rejected")
			}
		}
	}
	if err := verifyMerkleFrontier(v.context, v.nLeaves, view.indices, frontierLeafHashes, authentication.nodes, rootHash); err != nil {
		return err
	}
	return nil
}

func (v *Verifier) VerifyEvalAtFormalHash(rootHash []byte, gamma [][]uint64, rRows [][]uint64, open *DECSOpening, indices []int) bool {
	if v == nil {
		return false
	}
	if !sameDistinctOpeningIndices(open, indices, v.nLeaves) {
		return false
	}
	return v.verifyEvalFormalHash(rootHash, gamma, rRows, open) == nil
}

func sameDistinctOpeningIndices(open *DECSOpening, expected []int, nLeaves int) bool {
	if open == nil || open.EntryCount() != len(expected) || len(expected) == 0 {
		return false
	}
	previous := -1
	for _, idx := range expected {
		if idx < 0 || idx >= nLeaves {
			return false
		}
		if idx <= previous {
			return false
		}
		previous = idx
	}
	for i, idx := range open.AllIndices() {
		if idx != expected[i] {
			return false
		}
	}
	return true
}
