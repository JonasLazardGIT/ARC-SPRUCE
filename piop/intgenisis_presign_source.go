package piop

import (
	"fmt"
	"reflect"
	"time"

	decs "arc-spruce.invalid/artifact/decs"
	swDomain "arc-spruce.invalid/artifact/internal/domain"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const (
	// These identifiers are deliberately phase-specific. They are included in
	// both the canonical row-layout statement and the strict public extras,
	// so no other core/view relation can be accepted under this evaluator.
	intGenISISPreSignLayoutSourceOnlyCarrier = "intgenisis_presign_source_only_all_ternary_carrier"
	intGenISISPreSignRelationSourceOnly      = "intgenisis_presign_full_ring_all_ternary_source_only"

	intGenISISPreSignSourceNCols         = 32
	intGenISISPreSignSourcePackWidth     = 2
	intGenISISPreSignSourceCompression   = 1
	intGenISISPreSignSourceAlphabet      = 9
	intGenISISPreSignSourceDecodeDegree  = 8
	intGenISISPreSignSourceMembershipDeg = 9
)

// expectedIntGenISISPreSignSourceOnlyLayout derives the only accepted
// strict issuance layout from trusted public parameters. It intentionally
// does not accept transmitted dimensions or another core/view inventory.
func expectedIntGenISISPreSignSourceOnlyLayout(ringQ *ring.Ring, pub publicInputs, opts proofConfig) (rowLayout, error) {
	if ringQ == nil {
		return rowLayout{}, fmt.Errorf("PIOP: nil ring")
	}
	if int(ringQ.N) != 1024 || opts.NCols != intGenISISPreSignSourceNCols {
		return rowLayout{}, fmt.Errorf("PIOP: strict source-only issuance requires N=1024 and ncols=32 (got N=%d ncols=%d)", ringQ.N, opts.NCols)
	}
	if opts.IntGenISISMSECompression != intGenISISPreSignSourceCompression {
		return rowLayout{}, fmt.Errorf("PIOP: strict source-only issuance requires carrier compression level %d (got %d)", intGenISISPreSignSourceCompression, opts.IntGenISISMSECompression)
	}
	if len(pub.Com) != 1 || len(pub.CM) != 1 || len(pub.CM[0]) != 1 || len(pub.AS) != 1 || len(pub.AS[0]) != 1 {
		return rowLayout{}, fmt.Errorf("PIOP: strict source-only issuance requires commitment geometry Com/CM/AS=1/1x1/1x1")
	}
	x0Len, err := intGenISISX0LenFromPublic(pub)
	if err != nil {
		return rowLayout{}, err
	}
	mSources := int(ringQ.N) / opts.NCols
	sSources := int(ringQ.N) / opts.NCols
	eSources := int(ringQ.N) / opts.NCols
	mCarriers := intGenISISCompressedCarrierCount(mSources, intGenISISPreSignSourcePackWidth)
	sCarriers := intGenISISCompressedCarrierCount(sSources, intGenISISPreSignSourcePackWidth)
	eCarriers := intGenISISCompressedCarrierCount(eSources, intGenISISPreSignSourcePackWidth)
	cursor := 0
	mCarrierStart := cursor
	cursor += mCarriers
	sCarrierStart := cursor
	cursor += sCarriers
	eCarrierStart := cursor
	cursor += eCarriers

	l := &intGenISISPreSignRowLayout{
		LayoutKind:                 intGenISISPreSignLayoutSourceOnlyCarrier,
		RelationKind:               intGenISISPreSignRelationSourceOnly,
		MStart:                     -1,
		MCount:                     1,
		MAttrStart:                 -1,
		MAttrCount:                 1,
		KStart:                     -1,
		KCount:                     1,
		SStart:                     -1,
		SCount:                     1,
		EStart:                     -1,
		ECount:                     1,
		CoreRowCount:               0,
		BoundViewStart:             0,
		BoundViewCount:             cursor,
		MViewStart:                 -1,
		MAttrViewStart:             -1,
		KViewStart:                 -1,
		SViewStart:                 -1,
		EViewStart:                 -1,
		ViewRowsPerPoly:            int(ringQ.N) / opts.NCols,
		CommitmentRows:             1,
		MSECompressionLevel:        intGenISISPreSignSourceCompression,
		MSECompressionPackWidth:    intGenISISPreSignSourcePackWidth,
		MSECompressionAlphabet:     intGenISISPreSignSourceAlphabet,
		MSECompressionDecodeDegree: intGenISISPreSignSourceDecodeDegree,
		MSEMembershipDegree:        intGenISISPreSignSourceMembershipDeg,
		MCarrierStart:              mCarrierStart,
		MCarrierCount:              mCarriers,
		MCompressedSourceRows:      mSources,
		SCarrierStart:              sCarrierStart,
		SCarrierCount:              sCarriers,
		SCompressedSourceRows:      sSources,
		ECarrierStart:              eCarrierStart,
		ECarrierCount:              eCarriers,
		ECompressedSourceRows:      eSources,
	}
	return rowLayout{
		RingDegree:        int(ringQ.N),
		SigCount:          cursor,
		X0Len:             x0Len,
		IntGenISISPreSign: l,
	}, nil
}

func validateIntGenISISPreSignSourceOnlyLayout(ringQ *ring.Ring, pub publicInputs, layout rowLayout, ncols int) error {
	opts := proofConfig{NCols: ncols, IntGenISISMSECompression: intGenISISPreSignSourceCompression}
	expected, err := expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(layout, expected) {
		return fmt.Errorf("PIOP: strict source-only issuance layout differs from trusted layout")
	}
	return nil
}

func intGenISISPreSignDomains(ringQ *ring.Ring, opts proofConfig) (omega, omegaWitness, domainPoints []uint64, prepared *swDomain.Prepared, err error) {
	domainStart := phaseTimingStart(opts.PhaseRecorder)
	if opts.PhaseRecorder != nil {
		defer func() {
			opts.PhaseRecorder.RecordDuration("issuance.domain_preparation", time.Since(domainStart))
		}()
	}
	ncols := opts.NCols
	lvcsNCols := opts.LVCSNCols
	if ncols != intGenISISPreSignSourceNCols || lvcsNCols < ncols {
		return nil, nil, nil, nil, fmt.Errorf("strict source-only issuance requires ncols=32 and lvcs_ncols>=32")
	}
	if lvcsNCols+opts.Ell > opts.NLeaves {
		return nil, nil, nil, nil, fmt.Errorf("explicit domain: need lvcs_ncols+ell <= nleaves")
	}
	identity, err := opts.protocolBinding()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	prepared, omegaWitness, err = prepareRetainedDomain(identity, ringQ.Modulus[0], opts.NLeaves, ncols, lvcsNCols, opts.Ell)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("derive explicit domain: %w", err)
	}
	omega = prepared.CopyRange(0, lvcsNCols)
	domainPoints = prepared.CopyPoints()
	return omega, omegaWitness, domainPoints, prepared, nil
}

func buildIntGenISISPreSignSourceOnlyRows(ringQ *ring.Ring, pub publicInputs, wit witnessInputs, opts proofConfig, x0Len int) ([]*ring.Poly, []lvcs.RowInput, rowLayout, []uint64, []uint64, []uint64, *swDomain.Prepared, error) {
	var emptyLayout rowLayout
	layout, err := expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	if layout.X0Len != x0Len {
		return nil, nil, emptyLayout, nil, nil, nil, nil, fmt.Errorf("strict source-only x0 layout changed during construction")
	}
	omega, omegaWitness, domainPoints, preparedDomain, err := intGenISISPreSignDomains(ringQ, opts)
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	interp, err := newOmegaInterpolationPlan(omegaWitness, ringQ.Modulus[0])
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	makeRow := func(head []uint64) *ring.Poly { return interp.coeffPolyFromHead(ringQ, head) }
	mViews, err := intGenISISCoeffViewRowMaterials(ringQ, omegaWitness, wit.M, opts.NCols, interp)
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, fmt.Errorf("m source views: %w", err)
	}
	mCarriers, err := intGenISISBuildTernaryCarrierRowMaterials(ringQ, omegaWitness, mViews, intGenISISPreSignSourcePackWidth, interp, makeRow, "pre-sign M")
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	sViews, err := intGenISISCoeffViewRowMaterials(ringQ, omegaWitness, wit.S, opts.NCols, interp)
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, fmt.Errorf("s source views: %w", err)
	}
	sCarriers, err := intGenISISBuildTernaryCarrierRowMaterials(ringQ, omegaWitness, sViews, intGenISISPreSignSourcePackWidth, interp, makeRow, "pre-sign s")
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	eViews, err := intGenISISCoeffViewRowMaterials(ringQ, omegaWitness, wit.E, opts.NCols, interp)
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, fmt.Errorf("e source views: %w", err)
	}
	eCarriers, err := intGenISISBuildTernaryCarrierRowMaterials(ringQ, omegaWitness, eViews, intGenISISPreSignSourcePackWidth, interp, makeRow, "pre-sign e")
	if err != nil {
		return nil, nil, emptyLayout, nil, nil, nil, nil, err
	}
	materials := make([]intGenISISRowMaterial, 0, layout.SigCount)
	materials = append(materials, mCarriers...)
	materials = append(materials, sCarriers...)
	materials = append(materials, eCarriers...)
	if len(materials) != layout.SigCount || len(materials) != 48 {
		return nil, nil, emptyLayout, nil, nil, nil, nil, fmt.Errorf("strict source-only rows=%d want %d", len(materials), layout.SigCount)
	}
	rows := intGenISISRowMaterialPolys(materials)
	rowInputs := make([]lvcs.RowInput, len(materials))
	q := ringQ.Modulus[0]
	for i := range materials {
		rowInputs[i] = lvcs.RowInput{
			Head:       append([]uint64(nil), materials[i].Head...),
			Poly:       materials[i].Poly,
			PolyCoeffs: trimCoeffsCopy(materials[i].Poly.Coeffs[0], q),
		}
	}
	return rows, rowInputs, layout, omega, omegaWitness, domainPoints, preparedDomain, nil
}

func buildIntGenISISPreSignSourceOnly(ringQ *ring.Ring, pub publicInputs, wit witnessInputs, opts proofConfig, x0Len int) (*Proof, error) {
	rowsStart := phaseTimingStart(opts.PhaseRecorder)
	rows, rowInputs, layout, omega, omegaWitness, domainPoints, preparedDomain, err := buildIntGenISISPreSignSourceOnlyRows(ringQ, pub, wit, opts, x0Len)
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration("issuance.rows", time.Since(rowsStart))
	}
	if err != nil {
		return nil, err
	}
	replayStart := phaseTimingStart(opts.PhaseRecorder)
	set, err := buildIntGenISISPreSignSourceOnlyConstraintShape(ringQ, pub, layout, omegaWitness)
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration("issuance.replay_preparation", time.Since(replayStart))
	}
	if err != nil {
		return nil, err
	}
	rho := opts.Rho
	if rho <= 0 {
		rho = 1
	}
	for i := 0; i < rho; i++ {
		rows = append(rows, ringQ.NewPoly())
		rowInputs = append(rowInputs, lvcs.RowInput{})
	}
	prepared := &preparedCredentialBuild{
		ringQ:                      ringQ,
		rows:                       rows,
		rowInputs:                  rowInputs,
		rowLayout:                  layout,
		decsParams:                 decs.Params{},
		maskRowOffset:              layout.SigCount,
		witnessCount:               layout.SigCount,
		witnessNCols:               opts.NCols,
		omega:                      omega,
		omegaWitness:               omegaWitness,
		domainPoints:               domainPoints,
		preparedDomain:             preparedDomain,
		relationIdentity:           pub.HashRelation,
		authenticatedRowProvenance: true,
	}
	return buildCredentialProofPrepared(pub, wit, set, opts, prepared)
}

// buildIntGenISISPreSignSourceOnlyConstraintShape is the production strict
// compiler surface. The semantic relation IR constructs Q directly, so the
// prover needs the exact family cardinalities and algebraic degrees but must
// not materialize 1,024 audit-only aggregate polynomials. The full formal
// builder remains below as an independent test/oracle implementation.
func buildIntGenISISPreSignSourceOnlyConstraintShape(ringQ *ring.Ring, pub publicInputs, layout rowLayout, omega []uint64) (constraintShape, error) {
	if ringQ == nil || len(omega) != intGenISISPreSignSourceNCols {
		return constraintShape{}, fmt.Errorf("invalid retained source-only constraint shape domain")
	}
	if err := validateIntGenISISPreSignSourceOnlyLayout(ringQ, pub, layout, len(omega)); err != nil {
		return constraintShape{}, err
	}
	l := layout.IntGenISISPreSign
	parallelMembership := l.MCarrierCount + l.SCarrierCount + l.ECarrierCount
	aggregate := l.CommitmentRows * int(ringQ.N)
	if aggregate <= 0 {
		return constraintShape{}, fmt.Errorf("invalid retained source-only aggregate family count %d", aggregate)
	}
	return constraintShape{
		ParallelCount:  parallelMembership,
		AggregateCount: aggregate,
		ParallelAlgDeg: intGenISISPreSignSourceMembershipDeg,
		// The concrete decoder expressions have degree eight. The proof-level
		// ledger deliberately retains the paper's conservative d'=9 bound.
		AggregatedAlgDeg: intGenISISPaperAggregateDegree,
	}, nil
}

type intGenISISPreSignSourceOnlyReplayConfig struct {
	Ring         *ring.Ring
	Layout       intGenISISPreSignRowLayout
	DomainPoints []uint64
	Omega        []uint64
	Basis        *transformBridgeBasisCache
	Compression  intGenISISMSECompressionSpec
	CM           [][]uint64
	AS           [][]uint64
	Com          [][]uint64
}

func copyNTTLimb(p *ring.Poly, n int, q uint64, name string) ([]uint64, error) {
	if p == nil || len(p.Coeffs) == 0 || len(p.Coeffs[0]) < n {
		return nil, fmt.Errorf("invalid %s polynomial", name)
	}
	out := append([]uint64(nil), p.Coeffs[0][:n]...)
	for i := range out {
		out[i] %= q
	}
	return out, nil
}

func newIntGenISISPreSignSourceOnlyReplayConfig(ringQ *ring.Ring, pub publicInputs, layout rowLayout, omegaWitness, domainPoints []uint64) (*intGenISISPreSignSourceOnlyReplayConfig, error) {
	if ringQ == nil || len(omegaWitness) != intGenISISPreSignSourceNCols || len(domainPoints) == 0 {
		return nil, fmt.Errorf("invalid strict source-only replay domain")
	}
	if err := validateIntGenISISPreSignSourceOnlyLayout(ringQ, pub, layout, len(omegaWitness)); err != nil {
		return nil, err
	}
	l := layout.IntGenISISPreSign
	compression, err := newIntGenISISMSECompressionSpecForBound(ringQ.Modulus[0], intGenISISPreSignSourceCompression, pub.BoundB)
	if err != nil {
		return nil, err
	}
	basis, err := newTransformBridgeBasisCache(ringQ, omegaWitness, int(ringQ.N), l.ViewRowsPerPoly)
	if err != nil {
		return nil, fmt.Errorf("strict source-only transform basis: %w", err)
	}
	cm := make([][]uint64, len(pub.CM))
	as := make([][]uint64, len(pub.AS))
	com := make([][]uint64, len(pub.Com))
	for out := range pub.Com {
		cm[out], err = copyNTTLimb(pub.CM[out][0], int(ringQ.N), ringQ.Modulus[0], fmt.Sprintf("C_M[%d][0]", out))
		if err != nil {
			return nil, err
		}
		as[out], err = copyNTTLimb(pub.AS[out][0], int(ringQ.N), ringQ.Modulus[0], fmt.Sprintf("A_s[%d][0]", out))
		if err != nil {
			return nil, err
		}
		com[out], err = copyNTTLimb(pub.Com[out], int(ringQ.N), ringQ.Modulus[0], fmt.Sprintf("Com[%d]", out))
		if err != nil {
			return nil, err
		}
	}
	return &intGenISISPreSignSourceOnlyReplayConfig{
		Ring:         ringQ,
		Layout:       *l,
		DomainPoints: append([]uint64(nil), domainPoints...),
		Omega:        append([]uint64(nil), omegaWitness...),
		Basis:        basis,
		Compression:  compression,
		CM:           cm,
		AS:           as,
		Com:          com,
	}, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) sourceValueF(rows []uint64, start, sourceCount, source int) (uint64, error) {
	if source < 0 || source >= sourceCount {
		return 0, fmt.Errorf("source %d outside count %d", source, sourceCount)
	}
	idx := start + source/cfg.Layout.MSECompressionPackWidth
	if idx < 0 || idx >= len(rows) {
		return 0, fmt.Errorf("source carrier row %d outside rows=%d", idx, len(rows))
	}
	lane := source % cfg.Layout.MSECompressionPackWidth
	return evalPoly(cfg.Compression.DecodePolys[lane], rows[idx]%cfg.Ring.Modulus[0], cfg.Ring.Modulus[0]), nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) transformF(x uint64, t int, rows []uint64, kind byte) (uint64, error) {
	q := cfg.Ring.Modulus[0]
	blocks := cfg.Layout.ViewRowsPerPoly
	sum := uint64(0)
	for block := 0; block < blocks; block++ {
		var value uint64
		var err error
		switch kind {
		case 'm':
			value, err = cfg.sourceValueF(rows, cfg.Layout.MCarrierStart, cfg.Layout.MCompressedSourceRows, block)
		case 's':
			value, err = cfg.sourceValueF(rows, cfg.Layout.SCarrierStart, cfg.Layout.SCompressedSourceRows, block)
		case 'e':
			value, err = cfg.sourceValueF(rows, cfg.Layout.ECarrierStart, cfg.Layout.ECompressedSourceRows, block)
		default:
			return 0, fmt.Errorf("unknown source kind %q", kind)
		}
		if err != nil {
			return 0, err
		}
		sum = modAdd(sum, modMul(cfg.Basis.BlockFactors[t][block], value, q), q)
	}
	return modMul(evalPoly(cfg.Basis.TransformH[t], x, q), sum, q), nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) CoreEvaluator() constraintEvaluator {
	return func(evalIdx uint64, rows []uint64) ([]uint64, []uint64, error) {
		if cfg == nil || cfg.Ring == nil {
			return nil, nil, fmt.Errorf("nil strict source-only replay config")
		}
		if int(evalIdx) >= len(cfg.DomainPoints) {
			return nil, nil, fmt.Errorf("strict source-only eval index %d outside domain", evalIdx)
		}
		if len(rows) < cfg.Layout.WitnessRows() {
			return nil, nil, fmt.Errorf("strict source-only rows=%d want at least %d", len(rows), cfg.Layout.WitnessRows())
		}
		q := cfg.Ring.Modulus[0]
		x := cfg.DomainPoints[int(evalIdx)] % q
		fpar := make([]uint64, 0, cfg.Layout.MCarrierCount+cfg.Layout.SCarrierCount+cfg.Layout.ECarrierCount)
		for _, segment := range []struct{ start, count int }{{cfg.Layout.MCarrierStart, cfg.Layout.MCarrierCount}, {cfg.Layout.SCarrierStart, cfg.Layout.SCarrierCount}, {cfg.Layout.ECarrierStart, cfg.Layout.ECarrierCount}} {
			for i := 0; i < segment.count; i++ {
				fpar = append(fpar, intGenISISEvalMembership(q, cfg.Compression.MembershipPoly, rows[segment.start+i]%q))
			}
		}
		fagg := make([]uint64, 0, cfg.Layout.CommitmentRows*int(cfg.Ring.N))
		for out := 0; out < cfg.Layout.CommitmentRows; out++ {
			for t := 0; t < int(cfg.Ring.N); t++ {
				m, err := cfg.transformF(x, t, rows, 'm')
				if err != nil {
					return nil, nil, err
				}
				s, err := cfg.transformF(x, t, rows, 's')
				if err != nil {
					return nil, nil, err
				}
				e, err := cfg.transformF(x, t, rows, 'e')
				if err != nil {
					return nil, nil, err
				}
				v := modAdd(modMul(cfg.CM[out][t], m, q), modMul(cfg.AS[out][t], s, q), q)
				v = modAdd(v, e, q)
				selector := evalPoly(cfg.Basis.LagrangeBasis[t%len(cfg.Omega)], x, q)
				v = modSub(v, modMul(selector, cfg.Com[out][t], q), q)
				fagg = append(fagg, v)
			}
		}
		return fpar, fagg, nil
	}
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) sourceValueK(K *kf.Field, rows []kf.Elem, start, sourceCount, source int) (kf.Elem, error) {
	if source < 0 || source >= sourceCount {
		return K.Zero(), fmt.Errorf("source %d outside count %d", source, sourceCount)
	}
	idx := start + source/cfg.Layout.MSECompressionPackWidth
	if idx < 0 || idx >= len(rows) {
		return K.Zero(), fmt.Errorf("source carrier row %d outside rows=%d", idx, len(rows))
	}
	lane := source % cfg.Layout.MSECompressionPackWidth
	return K.EvalFPolyAtK(cfg.Compression.DecodePolys[lane], rows[idx]), nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) sourceValueKInto(K *kf.Field, dst *kf.Elem, rows []kf.Elem, start, sourceCount, source int) error {
	if source < 0 || source >= sourceCount {
		return fmt.Errorf("source %d outside count %d", source, sourceCount)
	}
	idx := start + source/cfg.Layout.MSECompressionPackWidth
	if idx < 0 || idx >= len(rows) {
		return fmt.Errorf("source carrier row %d outside rows=%d", idx, len(rows))
	}
	lane := source % cfg.Layout.MSECompressionPackWidth
	K.EvalFPolyAtKInto(dst, cfg.Compression.DecodePolys[lane], rows[idx])
	return nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) transformK(K *kf.Field, e kf.Elem, t int, rows []kf.Elem, kind byte) (kf.Elem, error) {
	blocks := cfg.Layout.ViewRowsPerPoly
	sum := K.Zero()
	for block := 0; block < blocks; block++ {
		var value kf.Elem
		var err error
		switch kind {
		case 'm':
			value, err = cfg.sourceValueK(K, rows, cfg.Layout.MCarrierStart, cfg.Layout.MCompressedSourceRows, block)
		case 's':
			value, err = cfg.sourceValueK(K, rows, cfg.Layout.SCarrierStart, cfg.Layout.SCompressedSourceRows, block)
		case 'e':
			value, err = cfg.sourceValueK(K, rows, cfg.Layout.ECarrierStart, cfg.Layout.ECompressedSourceRows, block)
		default:
			return K.Zero(), fmt.Errorf("unknown source kind %q", kind)
		}
		if err != nil {
			return K.Zero(), err
		}
		K.AddMulBaseInto(&sum, value, cfg.Basis.BlockFactors[t][block]%K.Q)
	}
	return K.Mul(K.EvalFPolyAtK(cfg.Basis.TransformH[t], e), sum), nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) evalParallelK(K *kf.Field, rows []kf.Elem) ([]kf.Elem, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only K replay config")
	}
	if len(rows) < cfg.Layout.WitnessRows() {
		return nil, fmt.Errorf("strict source-only K rows=%d want at least %d", len(rows), cfg.Layout.WitnessRows())
	}
	fpar := make([]kf.Elem, 0, cfg.Layout.MCarrierCount+cfg.Layout.SCarrierCount+cfg.Layout.ECarrierCount)
	for _, segment := range []struct{ start, count int }{{cfg.Layout.MCarrierStart, cfg.Layout.MCarrierCount}, {cfg.Layout.SCarrierStart, cfg.Layout.SCarrierCount}, {cfg.Layout.ECarrierStart, cfg.Layout.ECarrierCount}} {
		for i := 0; i < segment.count; i++ {
			fpar = append(fpar, intGenISISEvalKPolyAtElem(K, cfg.Compression.MembershipPoly, rows[segment.start+i]))
		}
	}
	return fpar, nil
}

type intGenISISPreSignParallelKScratch struct{}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) parallelConstraintCountK() int {
	if cfg == nil {
		return 0
	}
	return cfg.Layout.MCarrierCount + cfg.Layout.SCarrierCount + cfg.Layout.ECarrierCount
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) evalParallelKInto(K *kf.Field, rows, dst []kf.Elem, scratch *intGenISISPreSignParallelKScratch) error {
	if cfg == nil || cfg.Ring == nil || K == nil || scratch == nil {
		return fmt.Errorf("nil strict source-only K Into replay context")
	}
	if len(rows) < cfg.Layout.WitnessRows() {
		return fmt.Errorf("strict source-only K rows=%d want at least %d", len(rows), cfg.Layout.WitnessRows())
	}
	want := cfg.parallelConstraintCountK()
	if len(dst) != want {
		return fmt.Errorf("strict source-only K parallel destination=%d want %d", len(dst), want)
	}
	pos := 0
	for _, segment := range []struct{ start, count int }{{cfg.Layout.MCarrierStart, cfg.Layout.MCarrierCount}, {cfg.Layout.SCarrierStart, cfg.Layout.SCarrierCount}, {cfg.Layout.ECarrierStart, cfg.Layout.ECarrierCount}} {
		for i := 0; i < segment.count; i++ {
			K.EvalFPolyAtKInto(&dst[pos], cfg.Compression.MembershipPoly, rows[segment.start+i])
			pos++
		}
	}
	if pos != want {
		return fmt.Errorf("strict source-only K parallel output=%d want %d", pos, want)
	}
	return nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) ParallelKIntoEvaluator(K *kf.Field) (*semanticKConstraintInto, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only K Into replay config")
	}
	count := cfg.parallelConstraintCountK()
	return &semanticKConstraintInto{
		ParallelCount: count,
		NewScratch: func() any {
			return &intGenISISPreSignParallelKScratch{}
		},
		EvalInto: func(_ kf.Elem, rows, fpar, fagg []kf.Elem, raw any) error {
			if len(fagg) != 0 {
				return fmt.Errorf("strict source-only K parallel aggregate destination must be empty")
			}
			scratch, ok := raw.(*intGenISISPreSignParallelKScratch)
			if !ok {
				return fmt.Errorf("strict source-only K parallel scratch type %T", raw)
			}
			return cfg.evalParallelKInto(K, rows, fpar, scratch)
		},
	}, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) ParallelKEvaluator(K *kf.Field) (kParallelConstraintEvaluator, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only K replay config")
	}
	return func(_ kf.Elem, rows []kf.Elem) ([]kf.Elem, error) {
		return cfg.evalParallelK(K, rows)
	}, nil
}

func (cfg *intGenISISPreSignSourceOnlyReplayConfig) CoreKEvaluator(K *kf.Field) (kConstraintEvaluator, error) {
	if cfg == nil || cfg.Ring == nil || K == nil {
		return nil, fmt.Errorf("nil strict source-only K replay config")
	}
	return func(e kf.Elem, rows []kf.Elem) ([]kf.Elem, []kf.Elem, error) {
		fpar, err := cfg.evalParallelK(K, rows)
		if err != nil {
			return nil, nil, err
		}
		fagg := make([]kf.Elem, 0, cfg.Layout.CommitmentRows*int(cfg.Ring.N))
		for out := 0; out < cfg.Layout.CommitmentRows; out++ {
			for t := 0; t < int(cfg.Ring.N); t++ {
				m, err := cfg.transformK(K, e, t, rows, 'm')
				if err != nil {
					return nil, nil, err
				}
				s, err := cfg.transformK(K, e, t, rows, 's')
				if err != nil {
					return nil, nil, err
				}
				errVal, err := cfg.transformK(K, e, t, rows, 'e')
				if err != nil {
					return nil, nil, err
				}
				v := K.Zero()
				K.AddMulBaseInto(&v, m, cfg.CM[out][t])
				K.AddMulBaseInto(&v, s, cfg.AS[out][t])
				v = K.Add(v, errVal)
				selector := K.EvalFPolyAtK(cfg.Basis.LagrangeBasis[t%len(cfg.Omega)], e)
				v = K.Sub(v, K.Mul(selector, K.EmbedF(cfg.Com[out][t])))
				fagg = append(fagg, v)
			}
		}
		return fpar, fagg, nil
	}, nil
}

// intGenISISPreSignWeightedKPoly is a polynomial in X with coefficients in
// K, stored limb-wise. Its degree is at most |Omega|-1. It is compiled only
// from the public transform matrices and the Fiat--Shamir aggregate challenge.
