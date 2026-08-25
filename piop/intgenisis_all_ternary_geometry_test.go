package piop

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func allTernaryGeometryRing(t testing.TB) *ring.Ring {
	t.Helper()
	ringQ, err := ring.NewRing(1024, []uint64{credential.IntGenISISSharedModulusQ})
	if err != nil {
		t.Fatal(err)
	}
	return ringQ
}

func TestIntGenISISAllTernaryIssuanceGeometry(t *testing.T) {
	ringQ := allTernaryGeometryRing(t)
	zero := ringQ.NewPoly()
	pub := publicInputs{
		Com:   []*ring.Poly{zero},
		CM:    [][]*ring.Poly{{zero}},
		AS:    [][]*ring.Poly{{zero}},
		X0Len: 1,
	}
	opts := proofConfig{NCols: 32, IntGenISISMSECompression: 1}
	layout, err := expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
	if err != nil {
		t.Fatal(err)
	}
	l := layout.IntGenISISPreSign
	if layout.SigCount != 48 || l.WitnessRows() != 48 {
		t.Fatalf("issuance rows=%d/%d want 48/48", layout.SigCount, l.WitnessRows())
	}
	if l.MCarrierStart != 0 || l.MCarrierCount != 16 || l.MCompressedSourceRows != 32 ||
		l.SCarrierStart != 16 || l.SCarrierCount != 16 || l.SCompressedSourceRows != 32 ||
		l.ECarrierStart != 32 || l.ECarrierCount != 16 || l.ECompressedSourceRows != 32 {
		t.Fatalf("unexpected all-ternary issuance layout: %+v", *l)
	}
	shape, err := buildIntGenISISPreSignSourceOnlyConstraintShape(ringQ, pub, layout, make([]uint64, 32))
	if err != nil {
		t.Fatal(err)
	}
	if shape.ParallelCount != 48 || shape.AggregateCount != 1024 || shape.ParallelAlgDeg != 9 || shape.AggregatedAlgDeg != 9 {
		t.Fatalf("issuance constraint shape=%+v", shape)
	}
	if intGenISISPreSignSourceDecodeDegree > intGenISISConcreteAggregateDegreeBound {
		t.Fatalf("issuance concrete aggregate degree=%d want <=%d", intGenISISPreSignSourceDecodeDegree, intGenISISConcreteAggregateDegreeBound)
	}
}

func TestIntGenISISAllTernaryIssuanceCarrierMembershipAcrossEvaluators(t *testing.T) {
	ringQ := allTernaryGeometryRing(t)
	zero := ringQ.NewPoly()
	pub := publicInputs{
		Com:    []*ring.Poly{zero},
		CM:     [][]*ring.Poly{{zero}},
		AS:     [][]*ring.Poly{{zero}},
		BoundB: credential.IntGenISISLiveBound,
		X0Len:  1,
	}
	opts := proofConfig{NCols: 32, IntGenISISMSECompression: 1}
	layout, err := expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
	if err != nil {
		t.Fatal(err)
	}
	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	replay, err := newIntGenISISPreSignSourceOnlyReplayConfig(ringQ, pub, layout, omega, omega)
	if err != nil {
		t.Fatal(err)
	}
	valid := make([]uint64, 48)
	for i := range valid {
		valid[i] = 4 // Encodes the ternary pair (0,0).
	}
	parallel, _, err := replay.CoreEvaluator()(0, valid)
	if err != nil {
		t.Fatal(err)
	}
	if len(parallel) != 48 {
		t.Fatalf("base-field issuance parallel constraints=%d want 48", len(parallel))
	}
	for i, residual := range parallel {
		if residual != 0 {
			t.Fatalf("valid carrier %d residual=%d", i, residual)
		}
	}

	profile, ok := kf.LookupSmallWoodFieldProfile(ringQ.Modulus[0], 7)
	if !ok {
		t.Fatal("missing theta-7 retained field")
	}
	field, point, err := profile.Validate(omega)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := replay.ParallelKEvaluator(field)
	if err != nil {
		t.Fatal(err)
	}
	allocationFree, err := replay.ParallelKIntoEvaluator(field)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []int{0, 15, 16, 31, 32, 47} {
		mutated := append([]uint64(nil), valid...)
		mutated[row] = 9
		base, _, err := replay.CoreEvaluator()(0, mutated)
		if err != nil {
			t.Fatal(err)
		}
		if base[row] == 0 {
			t.Fatalf("base-field evaluator accepted non-alphabet carrier row %d", row)
		}
		rowsK := make([]kf.Elem, len(mutated))
		for i, value := range mutated {
			rowsK[i] = field.EmbedF(value)
		}
		gotK, err := ordinary(point, rowsK)
		if err != nil {
			t.Fatal(err)
		}
		intoK := makeKElementBuffer(48, field.Theta)
		scratch := allocationFree.NewScratch()
		if err := allocationFree.EvalInto(point, rowsK, intoK, nil, scratch); err != nil {
			t.Fatal(err)
		}
		for i := range gotK {
			if gotK[i].Limb[0] != base[i] || !elemEqual(field, gotK[i], intoK[i]) {
				t.Fatalf("carrier mutation row %d residual %d disagrees across evaluators", row, i)
			}
		}
	}
}

// TestIntGenISISAllTernaryIssuanceRejectsEveryNonTernaryMessageCoordinate
// exhausts both forbidden nearest-neighbour values at every logical payload
// and key coordinate.  For the high carrier lane, +/-2 leaves the base-9
// alphabet and is rejected by P_9.  For the low lane it can alias another
// syntactically valid carrier digit, so the full-ring commitment aggregate
// must reject the changed decoded message.  Together these are exactly the
// two compiled checks seen by a verifier after carrier packing.
func TestIntGenISISAllTernaryIssuanceRejectsEveryNonTernaryMessageCoordinate(t *testing.T) {
	ringQ := allTernaryGeometryRing(t)
	q := ringQ.Modulus[0]
	zero := ringQ.NewPoly()
	identity := ringQ.NewPoly()
	identity.Coeffs[0][0] = 1
	ringQ.NTT(identity, identity)
	pub := publicInputs{
		Com:    []*ring.Poly{zero},
		CM:     [][]*ring.Poly{{identity}},
		AS:     [][]*ring.Poly{{zero}},
		BoundB: credential.IntGenISISLiveBound,
		X0Len:  1,
	}
	opts := proofConfig{NCols: 32, IntGenISISMSECompression: 1}
	layout, err := expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
	if err != nil {
		t.Fatal(err)
	}
	omega := make([]uint64, opts.NCols)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	replay, err := newIntGenISISPreSignSourceOnlyReplayConfig(ringQ, pub, layout, omega, omega)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := intGenISISSemanticLayout(int(ringQ.N), pub.BoundB)
	if err != nil {
		t.Fatal(err)
	}
	if len(semantic.Attribute) != credential.IntGenISISPayloadLen || len(semantic.Key) != credential.IntGenISISPRFKeyTritLen {
		t.Fatalf("semantic slot counts=%d/%d", len(semantic.Attribute), len(semantic.Key))
	}
	seen := make([]bool, ringQ.N)
	checkSlot := func(kind string, logical int, slot credential.MessageSlot) {
		t.Helper()
		if slot.Poly != 0 || slot.Coeff < 0 || slot.Coeff >= int(ringQ.N) {
			t.Fatalf("%s slot %d=%+v outside the message polynomial", kind, logical, slot)
		}
		if seen[slot.Coeff] {
			t.Fatalf("physical message coordinate %d occurs more than once", slot.Coeff)
		}
		seen[slot.Coeff] = true

		sourceBlock := slot.Coeff / opts.NCols
		column := slot.Coeff % opts.NCols
		carrier := sourceBlock / replay.Layout.MSECompressionPackWidth
		carrierLane := sourceBlock % replay.Layout.MSECompressionPackWidth
		for _, invalid := range []int64{-2, 2} {
			rows := make([]uint64, replay.Layout.WitnessRows())
			for i := range rows {
				rows[i] = 4 // The valid all-zero pair (0,0).
			}
			rawCarrier := invalid + 4
			if carrierLane == 1 {
				rawCarrier = 3*invalid + 4
			}
			row := replay.Layout.MCarrierStart + carrier
			rows[row] = liftToField(q, rawCarrier)
			membership := intGenISISEvalMembership(q, replay.Compression.MembershipPoly, rows[row])
			if membership != 0 {
				continue
			}

			// A low-lane +/-2 may encode as a different legal base-9 digit.
			// With C_M=1 and Com=0, at least one full-ring aggregate equation
			// must then expose the nonzero decoded message.
			rejectedByAggregate := false
			x := omega[column]
			for coefficient := 0; coefficient < int(ringQ.N); coefficient++ {
				value, transformErr := replay.transformF(x, coefficient, rows, 'm')
				if transformErr != nil {
					t.Fatal(transformErr)
				}
				if value != 0 {
					rejectedByAggregate = true
					break
				}
			}
			if !rejectedByAggregate {
				t.Fatalf("compiled relation accepts %s[%d] at physical coefficient %d set to %d", kind, logical, slot.Coeff, invalid)
			}
		}
	}
	for i, slot := range semantic.Attribute {
		checkSlot("payload", i, slot)
	}
	for i, slot := range semantic.Key {
		checkSlot("key", i, slot)
	}
	for coefficient, covered := range seen {
		if !covered {
			t.Fatalf("physical message coordinate %d is not covered", coefficient)
		}
	}
}

func TestIntGenISISAllTernaryShowingGeometry(t *testing.T) {
	ringQ := allTernaryGeometryRing(t)
	zero := ringQ.NewPoly()
	pub := publicInputs{
		A:              [][]*ring.Poly{{zero, zero}},
		B:              []*ring.Poly{zero, zero, zero, zero},
		CM:             [][]*ring.Poly{{zero}},
		AS:             [][]*ring.Poly{{zero}},
		Tag:            make([]int64, 10),
		BoundB:         credential.IntGenISISLiveBound,
		HashInputBound: credential.IntGenISISHashInputBound,
		X0Len:          1,
		SignatureBound: int64(credential.IntGenISISNTRUBeta),
	}
	opts := proofConfig{
		NCols:                    32,
		IntGenISISMSECompression: 1,
		SigShortnessEncoding:     credential.IntGenISISShortnessEncoding5,
	}
	layout, err := expectedIntGenISISShowingLayout(ringQ, pub, opts)
	if err != nil {
		t.Fatal(err)
	}
	l := layout.IntGenISISShowing
	if layout.SigCount != 486 || l.WitnessRows() != 486 {
		t.Fatalf("showing rows=%d/%d want 486/486", layout.SigCount, l.WitnessRows())
	}
	if l.MCarrierStart != 320 || l.MCarrierCount != 16 || l.MCompressedSourceRows != 32 ||
		l.SCarrierStart != 336 || l.SCarrierCount != 16 ||
		l.ECarrierStart != 352 || l.ECarrierCount != 16 ||
		l.MuSigCarrierStart != 368 || l.X1CarrierStart+l.X1CarrierCount != 416 ||
		l.X1HatStart != 416 || l.ZHatStart != 448 ||
		l.PRFInputTraceStart != 480 || l.PRFInputTraceRows != 6 {
		t.Fatalf("unexpected all-ternary showing layout: %+v", *l)
	}

	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	boundPlan, err := prepareIntGenISISShowingBoundPlan(ringQ, pub, l)
	if err != nil {
		t.Fatal(err)
	}
	if len(boundPlan.rows) != 96 || len(boundPlan.polynomials) != 96 {
		t.Fatalf("showing bound families=%d/%d want 96/96", len(boundPlan.rows), len(boundPlan.polynomials))
	}
	for i, row := range boundPlan.rows {
		if row != l.MCarrierStart+i {
			t.Fatalf("showing bound row[%d]=%d want canonical contiguous row %d", i, row, l.MCarrierStart+i)
		}
	}

	shortness, err := intGenISISUShortnessLayoutSpec(ringQ, l, pub.SignatureBound)
	if err != nil {
		t.Fatal(err)
	}
	replay := &intGenISISShowingReplayConfig{
		Ring:        ringQ,
		Layout:      *l,
		Omega:       make([]uint64, 32),
		BoundRows:   boundPlan.rows,
		Shortness:   shortness,
		BridgeBasis: &transformBridgeBasisCache{LagrangeBasis: make([][]uint64, 32)},
	}
	parallel, _, err := replay.semanticConstraintShape()
	if err != nil {
		t.Fatal(err)
	}
	if parallel != 512 {
		t.Fatalf("showing parallel constraints=%d want 512", parallel)
	}
	bounds, err := computeRelationDegreeBounds(9, 9, 32, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounds.DQ != 319 || IntGenISISRelationDegreeBounds().DQ != 319 {
		t.Fatalf("showing degree ledger=%+v want dQ=319", bounds)
	}
}

func allTernaryShowingReplayFixture(t testing.TB) (*intGenISISShowingReplayConfig, proofConfig, []uint64) {
	t.Helper()
	ringQ := allTernaryGeometryRing(t)
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained BQ96/Q32 size profile")
	}
	config, err := NewShowingProfileConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	opts := config.options
	tagLen, ok := credential.IntGenISISPRFProfileTagElements(profile.PRFProfile)
	if !ok {
		t.Fatalf("unsupported PRF profile %q", profile.PRFProfile)
	}
	zero := ringQ.NewPoly()
	identity := ringQ.NewPoly()
	identity.Coeffs[0][0] = 1
	ringQ.NTT(identity, identity)
	pub := publicInputs{
		A:              [][]*ring.Poly{{zero, zero}},
		B:              []*ring.Poly{zero, zero, zero, zero},
		CM:             [][]*ring.Poly{{identity}},
		AS:             [][]*ring.Poly{{zero}},
		Tag:            make([]int64, tagLen),
		BoundB:         credential.IntGenISISLiveBound,
		X0Len:          1,
		SignatureBound: int64(credential.IntGenISISNTRUBeta),
		HashInputBound: credential.IntGenISISHashInputBound,
		RingDegree:     int(ringQ.N),
		IntGenISIS:     true,
	}
	for i := range pub.Tag {
		pub.Tag[i] = int64(100 + i)
	}
	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, int(ringQ.N), opts)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := expectedIntGenISISShowingLayout(ringQ, pub, opts)
	if err != nil {
		t.Fatal(err)
	}
	omega := make([]uint64, opts.NCols)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	replay, err := newIntGenISISShowingReplayConfig(ringQ, pub, layout, omega, omega)
	if err != nil {
		t.Fatal(err)
	}
	return replay, opts, omega
}

func equalBaseResiduals(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func TestIntGenISISAllTernaryShowingFullEvaluatorEquivalence(t *testing.T) {
	replay, opts, omega := allTernaryShowingReplayFixture(t)
	q := replay.Ring.Modulus[0]
	fieldProfile, ok := kf.LookupSmallWoodFieldProfile(q, opts.Theta)
	if !ok {
		t.Fatalf("missing theta-%d retained field", opts.Theta)
	}
	field, genericPoint, err := fieldProfile.Validate(omega)
	if err != nil {
		t.Fatal(err)
	}
	baseEvaluator := replay.CoreEvaluator()
	ordinary, err := replay.CoreKEvaluator(field)
	if err != nil {
		t.Fatal(err)
	}
	allocationFree, err := replay.CoreKIntoEvaluator(field)
	if err != nil {
		t.Fatal(err)
	}
	rowsF := make([]uint64, replay.Layout.WitnessRows())
	rowsK := make([]kf.Elem, len(rowsF))
	for i := range rowsF {
		rowsF[i] = uint64(17*i+3) % q
		rowsK[i] = field.EmbedF(rowsF[i])
	}
	fparInto := makeKElementBuffer(allocationFree.ParallelCount, field.Theta)
	faggInto := makeKElementBuffer(allocationFree.AggregateCount, field.Theta)
	scratch := allocationFree.NewScratch()
	compareK := func(label string, got, into []kf.Elem) {
		t.Helper()
		if len(got) != len(into) {
			t.Fatalf("%s residual lengths=%d/%d", label, len(got), len(into))
		}
		for i := range got {
			if !elemEqual(field, got[i], into[i]) {
				t.Fatalf("%s ordinary/Into residual %d differs", label, i)
			}
		}
	}
	for _, evalIdx := range []int{0, 7, len(replay.DomainPoints) - 1} {
		fpar, fagg, err := baseEvaluator(uint64(evalIdx), rowsF)
		if err != nil {
			t.Fatal(err)
		}
		e := field.EmbedF(replay.DomainPoints[evalIdx] % q)
		gotPar, gotAgg, err := ordinary(e, rowsK)
		if err != nil {
			t.Fatal(err)
		}
		if err := allocationFree.EvalInto(e, rowsK, fparInto, faggInto, scratch); err != nil {
			t.Fatal(err)
		}
		if len(gotPar) != len(fpar) || len(gotAgg) != len(fagg) {
			t.Fatalf("eval %d residual shapes F=(%d,%d) K=(%d,%d)", evalIdx, len(fpar), len(fagg), len(gotPar), len(gotAgg))
		}
		for i, value := range fpar {
			if !elemEqual(field, gotPar[i], field.EmbedF(value)) || !elemEqual(field, gotPar[i], fparInto[i]) {
				t.Fatalf("eval %d parallel residual %d differs across F/K/K-Into", evalIdx, i)
			}
		}
		for i, value := range fagg {
			if !elemEqual(field, gotAgg[i], field.EmbedF(value)) || !elemEqual(field, gotAgg[i], faggInto[i]) {
				t.Fatalf("eval %d aggregate residual %d differs across F/K/K-Into", evalIdx, i)
			}
		}
	}

	// Also compare both K implementations at a genuine extension-field point;
	// this exercises the non-embedded branches that have no base-field analogue.
	gotPar, gotAgg, err := ordinary(genericPoint, rowsK)
	if err != nil {
		t.Fatal(err)
	}
	if err := allocationFree.EvalInto(genericPoint, rowsK, fparInto, faggInto, scratch); err != nil {
		t.Fatal(err)
	}
	compareK("generic parallel", gotPar, fparInto)
	compareK("generic aggregate", gotAgg, faggInto)
}

func TestIntGenISISAllTernaryShowingTamperCoverage(t *testing.T) {
	replay, _, _ := allTernaryShowingReplayFixture(t)
	rows := make([]uint64, replay.Layout.WitnessRows())
	for i := range rows {
		rows[i] = 4
	}
	baseEvaluator := replay.CoreEvaluator()
	basePar, baseAgg, err := baseEvaluator(0, rows)
	if err != nil {
		t.Fatal(err)
	}
	for carrier := 0; carrier < replay.Layout.MCarrierCount; carrier++ {
		mutated := append([]uint64(nil), rows...)
		row := replay.Layout.MCarrierStart + carrier
		mutated[row] = 5 // Another legal carrier: aggregate coverage must catch it.
		gotPar, gotAgg, err := baseEvaluator(0, mutated)
		if err != nil {
			t.Fatal(err)
		}
		if !equalBaseResiduals(basePar, gotPar) {
			t.Fatalf("legal M carrier %d mutation unexpectedly changed a membership residual", carrier)
		}
		if equalBaseResiduals(baseAgg, gotAgg) {
			t.Fatalf("M carrier %d is not bound by the showing aggregate", carrier)
		}
	}

	if replay.PRFInputTrace == nil {
		t.Fatal("missing retained PRF input-trace relation")
	}
	prfEvaluator := replay.PRFInputTrace.Evaluator(replay.DomainPoints)
	baselineByColumn := make([][]uint64, len(replay.Omega))
	for column := range baselineByColumn {
		_, baselineByColumn[column], err = prfEvaluator(uint64(column), rows)
		if err != nil {
			t.Fatal(err)
		}
	}
	for scalar := 0; scalar < replay.Layout.PRFInputTraceLogical; scalar++ {
		column := scalar % len(replay.Omega)
		row := replay.Layout.PRFInputTraceStart + scalar/len(replay.Omega)
		mutated := append([]uint64(nil), rows...)
		mutated[row]++
		_, got, err := prfEvaluator(uint64(column), mutated)
		if err != nil {
			t.Fatal(err)
		}
		if equalBaseResiduals(baselineByColumn[column], got) {
			t.Fatalf("PRF trace scalar %d (row=%d column=%d) is not bound", scalar, row, column)
		}
	}

	for lane := range replay.PRFInputTrace.Tag {
		mutatedRelation := *replay.PRFInputTrace
		mutatedRelation.Tag = append([]uint64(nil), replay.PRFInputTrace.Tag...)
		mutatedRelation.Tag[lane] = modAdd(mutatedRelation.Tag[lane], 1, replay.Ring.Modulus[0])
		_, got, err := mutatedRelation.Evaluator(replay.DomainPoints)(0, rows)
		if err != nil {
			t.Fatal(err)
		}
		if equalBaseResiduals(baselineByColumn[0], got) {
			t.Fatalf("public PRF tag lane %d is not bound", lane)
		}
	}
}
