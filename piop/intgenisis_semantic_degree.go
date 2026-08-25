package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

type intGenISISDegreeMetadata struct {
	ParallelAlgDegree     int    `json:"parallel_alg_degree"`
	AggregatedAlgDegree   int    `json:"aggregated_alg_degree"`
	LogicalRowDegree      int    `json:"logical_row_degree"`
	ParallelDegreeBound   int    `json:"parallel_degree_bound"`
	AggregateDegreeBound  int    `json:"aggregate_degree_bound"`
	GenericDegreeEnvelope int    `json:"generic_degree_envelope"`
	RelationDQ            int    `json:"relation_dq"`
	MaskDegreeBound       int    `json:"mask_degree_bound"`
	DominantDegreeSource  string `json:"dominant_degree_source"`
	TernaryDegree         int    `json:"ternary_degree"`
	ShortnessDegree       int    `json:"shortness_degree,omitempty"`
	SignatureDegree       int    `json:"signature_degree,omitempty"`
	PRFDegree             int    `json:"prf_degree,omitempty"`
	CompressionLevel      int    `json:"compression_level,omitempty"`
	CompressionPackWidth  int    `json:"compression_pack_width,omitempty"`
	CompressionDegree     int    `json:"compression_degree,omitempty"`
}

const (
	intGenISISConcreteAggregateDegreeBound = 8
	intGenISISPaperAggregateDegree         = 9
)

func intGenISISDegreeMetadataForLayout(ringQ *ring.Ring, pub publicInputs, layout rowLayout, opts proofConfig) (intGenISISDegreeMetadata, error) {
	if ringQ == nil {
		return intGenISISDegreeMetadata{}, fmt.Errorf("nil ring")
	}
	s := opts.NCols
	if s <= 0 {
		return intGenISISDegreeMetadata{}, fmt.Errorf("invalid retained ncols=%d", s)
	}
	ellPrime := opts.EllPrime
	if ellPrime <= 0 {
		return intGenISISDegreeMetadata{}, fmt.Errorf("invalid retained ell_prime=%d", ellPrime)
	}
	meta := intGenISISDegreeMetadata{
		TernaryDegree: intGenISISMembershipDegree(pub.BoundB),
	}
	compressionDesc, err := intGenISISMSECompressionDescriptorForBound(opts.IntGenISISMSECompression, pub.BoundB)
	if err != nil {
		return intGenISISDegreeMetadata{}, err
	}
	meta.CompressionLevel = compressionDesc.Level
	meta.CompressionPackWidth = compressionDesc.PackWidth
	if compressionDesc.Level > 0 {
		meta.CompressionDegree = compressionDesc.MembershipDeg
	}
	switch {
	case layout.IntGenISISPreSign != nil:
		l := layout.IntGenISISPreSign
		if l.LayoutKind != intGenISISPreSignLayoutSourceOnlyCarrier ||
			l.RelationKind != intGenISISPreSignRelationSourceOnly ||
			l.MSECompressionLevel != 1 || l.MSECompressionPackWidth != 2 ||
			l.MSECompressionAlphabet != 9 || l.MSECompressionDecodeDegree != 8 ||
			l.MSEMembershipDegree != 9 {
			return intGenISISDegreeMetadata{}, fmt.Errorf("invalid retained pre-sign source-only degree metadata")
		}
		meta.CompressionLevel = l.MSECompressionLevel
		meta.CompressionPackWidth = l.MSECompressionPackWidth
		meta.CompressionDegree = l.MSEMembershipDegree
		meta.TernaryDegree = l.MSEMembershipDegree
		meta.ParallelAlgDegree = 9
		meta.AggregatedAlgDegree = intGenISISPaperAggregateDegree
		meta.DominantDegreeSource = "source_carrier_membership"
	case layout.IntGenISISShowing != nil:
		l := layout.IntGenISISShowing
		if l.LayoutKind != intGenISISShowingLayout {
			return intGenISISDegreeMetadata{}, fmt.Errorf("invalid retained showing layout %q", l.LayoutKind)
		}
		if compressionDesc.Level > 0 {
			meta.TernaryDegree = compressionDesc.MembershipDeg
		}
		if !l.HashSourceCarrier || l.HashCarrierMembershipDegree != ternaryCarrierAlphabet || l.HashCarrierDecodeDegree != ternaryCarrierAlphabet-1 {
			return intGenISISDegreeMetadata{}, fmt.Errorf("invalid retained hash-carrier degree metadata")
		}
		meta.TernaryDegree = maxInt(meta.TernaryDegree, l.HashCarrierMembershipDegree)
		sigBound, err := intGenISISSignatureBoundFromPublic(pub)
		if err != nil {
			return intGenISISDegreeMetadata{}, err
		}
		shortSpec, err := intGenISISUShortnessLayoutSpec(ringQ, l, sigBound)
		if err != nil {
			return intGenISISDegreeMetadata{}, err
		}
		shortDegree := signatureShortnessMaxDegree(shortSpec)
		meta.ShortnessDegree = maxInt(shortDegree, intGenISISDirectSignatureRangeDegree(sigBound))
		meta.SignatureDegree = 2
		meta.ParallelAlgDegree = maxInt(maxInt(meta.SignatureDegree, meta.TernaryDegree), meta.ShortnessDegree)
		params, err := loadPRFParamsForOpts(opts)
		if err != nil {
			return intGenISISDegreeMetadata{}, fmt.Errorf("load direct PRF relation parameters: %w", err)
		}
		if params.D > uint64(^uint(0)>>1) {
			return intGenISISDegreeMetadata{}, fmt.Errorf("direct PRF degree overflows int: %d", params.D)
		}
		meta.PRFDegree = int(params.D)
		compiledAggregateDegree := maxInt(2, meta.PRFDegree)
		if compressionDesc.Level > 0 {
			compiledAggregateDegree = maxInt(compiledAggregateDegree, compressionDesc.DecodeDegree)
		}
		compiledAggregateDegree = maxInt(compiledAggregateDegree, l.HashCarrierDecodeDegree)
		if compiledAggregateDegree > intGenISISConcreteAggregateDegreeBound {
			return intGenISISDegreeMetadata{}, fmt.Errorf(
				"compiled aggregate degree=%d exceeds concrete bound %d",
				compiledAggregateDegree, intGenISISConcreteAggregateDegreeBound,
			)
		}
		// The paper instantiates one conservative degree-nine bound for both
		// constraint families. The concrete aggregate expressions remain degree
		// at most eight, but the manifest-facing ledger deliberately uses d'=9.
		meta.AggregatedAlgDegree = intGenISISPaperAggregateDegree
		meta.DominantDegreeSource = intGenISISDominantDegreeSource([]struct {
			name string
			deg  int
		}{
			{"shortness", meta.ShortnessDegree},
			{"compression", meta.CompressionDegree},
			{"bounded_range", meta.TernaryDegree},
			{"signature", meta.SignatureDegree},
			{"direct_prf", meta.PRFDegree},
		})
	default:
		return intGenISISDegreeMetadata{}, fmt.Errorf("proof is not an IntGenISIS relation")
	}
	bounds, err := computeRelationDegreeBounds(meta.ParallelAlgDegree, meta.AggregatedAlgDegree, s, ellPrime)
	if err != nil {
		return intGenISISDegreeMetadata{}, err
	}
	canonical := IntGenISISRelationDegreeBounds()
	if bounds != canonical {
		return intGenISISDegreeMetadata{}, fmt.Errorf(
			"compiled IntGenISIS relation degree ledger=%+v want canonical ledger=%+v", bounds, canonical,
		)
	}
	meta.LogicalRowDegree = bounds.LogicalRow
	meta.ParallelDegreeBound = bounds.Parallel
	meta.AggregateDegreeBound = bounds.AggregateWeighted
	meta.GenericDegreeEnvelope = bounds.GenericEnvelope
	meta.RelationDQ = bounds.DQ
	meta.MaskDegreeBound = bounds.DQ
	return meta, nil
}

func intGenISISDegreeMetadataForProof(proof *Proof, pub publicInputs, opts proofConfig) (intGenISISDegreeMetadata, error) {
	if proof == nil {
		return intGenISISDegreeMetadata{}, fmt.Errorf("nil proof")
	}
	if pub.RingDegree <= 0 || opts.RingDegree != pub.RingDegree {
		return intGenISISDegreeMetadata{}, fmt.Errorf("trusted ring degree mismatch: public=%d verifier=%d", pub.RingDegree, opts.RingDegree)
	}
	if proof.RingDegree != pub.RingDegree || proof.rowLayout.RingDegree != pub.RingDegree {
		return intGenISISDegreeMetadata{}, fmt.Errorf("proof ring degree does not match trusted ring degree %d", pub.RingDegree)
	}
	if proof.NColsUsed != opts.NCols {
		return intGenISISDegreeMetadata{}, fmt.Errorf("proof ncols=%d want verifier ncols=%d", proof.NColsUsed, opts.NCols)
	}
	ringQ, err := credential.LoadRingWithDegree(pub.RingDegree)
	if err != nil {
		return intGenISISDegreeMetadata{}, err
	}
	return intGenISISDegreeMetadataForLayout(ringQ, pub, proof.rowLayout, opts)
}

func validateIntGenISISProofDegreeMetadata(proof *Proof, pub publicInputs, opts proofConfig) error {
	if proof != nil && proof.rowLayout.IntGenISISPreSign != nil && proof.rowLayout.IntGenISISPreSign.LayoutKind == intGenISISPreSignLayoutSourceOnlyCarrier {
		if proof.rowLayout.IntGenISISPreSign.MSECompressionLevel != 1 {
			return fmt.Errorf("retained source-only pre-sign carrier compression level=%d want 1", proof.rowLayout.IntGenISISPreSign.MSECompressionLevel)
		}
	}
	if proof != nil && proof.rowLayout.IntGenISISShowing != nil {
		got := proof.rowLayout.IntGenISISShowing.MSECompressionLevel
		want := opts.IntGenISISMSECompression
		if want < 0 {
			return fmt.Errorf("invalid retained compression level=%d", want)
		}
		if got != want {
			return fmt.Errorf("IntGenISIS M/s/e compression level=%d want verifier option %d", got, want)
		}
		gotProjection := intGenISISProjectionModeFromLayout(proof.rowLayout.IntGenISISShowing)
		wantProjection := intGenISISReplayProjection
		if gotProjection != wantProjection {
			return fmt.Errorf("IntGenISIS replay projection=%q want verifier option %q", gotProjection, wantProjection)
		}
	}
	meta, err := intGenISISDegreeMetadataForProof(proof, pub, opts)
	if err != nil {
		return err
	}
	if err := validateIntGenISISDegreeCaps(proof.MaskDegreeBound, proof.QDegreeBound, meta.RelationDQ); err != nil {
		return err
	}
	return nil
}

func validateIntGenISISDegreeCaps(maskDegree, qDegree, want int) error {
	canonicalDQ := IntGenISISRelationDegreeBounds().DQ
	if want != canonicalDQ {
		return fmt.Errorf("IntGenISIS relation dQ=%d want canonical dQ=%d", want, canonicalDQ)
	}
	if maskDegree != qDegree {
		return fmt.Errorf("IntGenISIS mask/Q degree caps differ: mask=%d Q=%d", maskDegree, qDegree)
	}
	if maskDegree != want {
		return fmt.Errorf("IntGenISIS mask/Q degree cap=%d want relation dQ=%d", maskDegree, want)
	}
	return nil
}

func intGenISISDominantDegreeSource(items []struct {
	name string
	deg  int
}) string {
	bestName := ""
	bestDeg := -1
	for _, item := range items {
		if item.deg > bestDeg {
			bestDeg = item.deg
			bestName = item.name
		}
	}
	return bestName
}

func intGenISISCoeffViewRowMaterials(ringQ *ring.Ring, omega []uint64, rows []*ring.Poly, ncols int, interp *omegaInterpolationPlan) ([]intGenISISRowMaterial, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(omega) < ncols {
		return nil, fmt.Errorf("omega len=%d < ncols=%d", len(omega), ncols)
	}
	if ncols <= 0 || int(ringQ.N)%ncols != 0 {
		return nil, fmt.Errorf("invalid coefficient view ncols=%d for ring_degree=%d", ncols, ringQ.N)
	}
	if interp == nil {
		var err error
		interp, err = newOmegaInterpolationPlan(omega[:ncols], ringQ.Modulus[0])
		if err != nil {
			return nil, err
		}
	}
	q := ringQ.Modulus[0]
	out := make([]intGenISISRowMaterial, 0, len(rows)*int(ringQ.N)/ncols)
	for rowIdx, row := range rows {
		if row == nil || len(row.Coeffs) == 0 || len(row.Coeffs[0]) != int(ringQ.N) {
			return nil, fmt.Errorf("invalid coefficient view source row %d", rowIdx)
		}
		for start := 0; start < int(ringQ.N); start += ncols {
			head := make([]uint64, ncols)
			for i := 0; i < ncols; i++ {
				head[i] = row.Coeffs[0][start+i] % q
			}
			coeff := interp.coeffPolyFromHead(ringQ, head)
			out = append(out, intGenISISRowMaterial{Poly: coeff, Head: head})
		}
	}
	return out, nil
}

func intGenISISUShortnessDigitRowMaterials(ringQ *ring.Ring, omega []uint64, uRows []*ring.Poly, ncols int, spec linfSpec, interp *omegaInterpolationPlan) ([]intGenISISRowMaterial, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if spec.UsesAbsRow {
		return nil, fmt.Errorf("IntGenISIS u shortness requires signed digit spec")
	}
	if spec.EncodingID == "" || len(spec.Radices) != spec.L || len(spec.Weights) != spec.L || spec.L <= 0 {
		return nil, fmt.Errorf("unexpected IntGenISIS shortness spec encoding=%q radices=%d weights=%d L=%d", spec.EncodingID, len(spec.Radices), len(spec.Weights), spec.L)
	}
	if len(omega) < ncols {
		return nil, fmt.Errorf("omega len=%d < ncols=%d", len(omega), ncols)
	}
	if ncols <= 0 || int(ringQ.N)%ncols != 0 {
		return nil, fmt.Errorf("invalid coefficient view ncols=%d for ring_degree=%d", ncols, ringQ.N)
	}
	if interp == nil {
		var err error
		interp, err = newOmegaInterpolationPlan(omega[:ncols], ringQ.Modulus[0])
		if err != nil {
			return nil, err
		}
	}
	q := ringQ.Modulus[0]
	out := make([]intGenISISRowMaterial, 0, len(uRows)*(int(ringQ.N)/ncols)*spec.L)
	for rowIdx, row := range uRows {
		if row == nil || len(row.Coeffs) == 0 || len(row.Coeffs[0]) != int(ringQ.N) {
			return nil, fmt.Errorf("invalid u shortness source row %d", rowIdx)
		}
		for start := 0; start < int(ringQ.N); start += ncols {
			heads := make([][]uint64, spec.L)
			for lane := range heads {
				heads[lane] = make([]uint64, ncols)
			}
			for j := 0; j < ncols; j++ {
				value := centeredLift(row.Coeffs[0][start+j]%q, q)
				digits, err := decomposeLinfDigitsShifted(value, spec)
				if err != nil {
					return nil, fmt.Errorf("u shortness row %d coeff %d: %w", rowIdx, start+j, err)
				}
				for lane, digit := range digits {
					heads[lane][j] = liftToField(q, digit)
				}
			}
			for lane := 0; lane < spec.L; lane++ {
				head := append([]uint64(nil), heads[lane]...)
				coeff := interp.coeffPolyFromHead(ringQ, head)
				out = append(out, intGenISISRowMaterial{Poly: coeff, Head: head})
			}
		}
	}
	return out, nil
}

func intGenISISViewRowIndices(start, count int) []int {
	out := make([]int, count)
	for i := range out {
		out[i] = start + i
	}
	return out
}

func intGenISISEvalMembership(q uint64, coeffs []uint64, v uint64) uint64 {
	return evalPoly(coeffs, v%q, q) % q
}

func intGenISISEvalKPolyAtElem(K *kf.Field, coeffs []uint64, x kf.Elem) kf.Elem {
	if K == nil || len(coeffs) == 0 {
		return K.Zero()
	}
	out := K.EmbedF(coeffs[len(coeffs)-1])
	for i := len(coeffs) - 2; i >= 0; i-- {
		out = K.Add(K.Mul(out, x), K.EmbedF(coeffs[i]))
	}
	return out
}
