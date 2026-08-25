package piop

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func inputTraceTestRingAndDomain(t testing.TB) (*ring.Ring, []uint64, *omegaInterpolationPlan) {
	t.Helper()
	const q = uint64(1017857)
	ringQ, err := ring.NewRing(1024, []uint64{q})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	omega := make([]uint64, prfInputTracePackWidth)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	interp, err := newOmegaInterpolationPlan(omega, q)
	if err != nil {
		t.Fatalf("interpolation plan: %v", err)
	}
	return ringQ, omega, interp
}

func inputTraceTestWitness(t *testing.T, paramsFile string) (*prf.Params, *prf.InputTrace, [4]prf.Elem) {
	t.Helper()
	var profileID prf.EmbeddedProfileID
	switch paramsFile {
	case "prf_params_tag10.json":
		profileID = prf.EmbeddedProfileTag10
	case "prf_params_tag13.json":
		profileID = prf.EmbeddedProfileTag13
	default:
		t.Fatalf("unsupported test PRF parameter file %q", paramsFile)
	}
	params, _, err := prf.LoadEmbeddedParams(profileID)
	if err != nil {
		t.Fatalf("load params: %v", err)
	}
	key := make([]prf.Elem, params.LenKey)
	for i := range key {
		key[i] = prf.Elem(11 + i)
	}
	trace, err := prf.TraceInputWitnessNonce(key, 7, params)
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	return params, trace, [4]prf.Elem{1, 1, 1, 0}
}

func assertPRFRelationBindsEveryTagLane(t testing.TB, constraints []prf.InputTraceConstraint, tagCount int) {
	t.Helper()
	publicBound := make([]bool, tagCount)
	committedBound := make([]bool, tagCount)
	for _, constraint := range constraints {
		for _, term := range constraint.Terms {
			switch term.Ref.Kind {
			case prf.InputTraceRefPublicTag:
				if term.Ref.Index >= 0 && term.Ref.Index < tagCount {
					publicBound[term.Ref.Index] = true
				}
			case prf.InputTraceRefFinalTagState:
				if term.Ref.Index >= 0 && term.Ref.Index < tagCount {
					committedBound[term.Ref.Index] = true
				}
			}
		}
	}
	for lane := 0; lane < tagCount; lane++ {
		if !publicBound[lane] {
			t.Fatalf("public tag lane %d is absent from the retained relation", lane)
		}
		// Lanes zero through three are intentionally substituted out and bound
		// directly to authenticated key/nonce sources. Every remaining terminal
		// lane must retain its committed-state binding.
		if lane >= 4 && !committedBound[lane] {
			t.Fatalf("committed final-tag lane %d is absent from the retained relation", lane)
		}
	}
}

func TestPackPRFInputTraceTargetGeometry(t *testing.T) {
	ringQ, omega, interp := inputTraceTestRingAndDomain(t)
	for _, tc := range []struct {
		file          string
		wantLogical   int
		wantPadding   int
		wantResiduals int
	}{
		{"prf_params_tag10.json", 189, 3, 199},
		{"prf_params_tag13.json", 192, 0, 205},
	} {
		t.Run(tc.file, func(t *testing.T) {
			params, trace, bits := inputTraceTestWitness(t, tc.file)
			start := 41
			packed, err := packCanonicalPRFInputTraceRows(ringQ, start, trace, bits, func(head []uint64) *ring.Poly {
				return interp.coeffPolyFromHead(ringQ, head)
			})
			if err != nil {
				t.Fatalf("pack: %v", err)
			}
			layout := packed.Layout
			if layout.PackedRows != 6 || len(packed.Rows) != 6 || layout.LogicalScalars != tc.wantLogical || layout.PaddingScalars != tc.wantPadding {
				t.Fatalf("layout rows/logical/padding=%d/%d/%d", layout.PackedRows, layout.LogicalScalars, layout.PaddingScalars)
			}
			if layout.BridgeMatrices != 0 {
				t.Fatalf("retained bridge matrices=%d want 0", layout.BridgeMatrices)
			}
			if err := validatePRFInputTraceLayout(layout, params.LenTag, start+len(packed.Rows)); err != nil {
				t.Fatalf("validate layout: %v", err)
			}
			ir, err := prf.BuildInputTraceIR(params)
			if err != nil {
				t.Fatalf("build input-trace IR: %v", err)
			}
			constraints, err := inputTraceConstraintsWithoutOmittedFinals(ir)
			if err != nil {
				t.Fatalf("build retained constraints: %v", err)
			}
			if got := len(layout.NonceBits) + len(constraints); got != tc.wantResiduals {
				t.Fatalf("retained residuals=%d want %d", got, tc.wantResiduals)
			}
			assertPRFRelationBindsEveryTagLane(t, constraints, params.LenTag)
			heads := make([][]uint64, len(packed.Rows))
			for i, row := range packed.Rows {
				heads[i], err = rowHeadOnOmega(ringQ, omega, row.Poly, len(omega))
				if err != nil {
					t.Fatalf("row %d head: %v", i, err)
				}
				if len(row.Head) != len(heads[i]) {
					t.Fatalf("row %d retained head width=%d want %d", i, len(row.Head), len(heads[i]))
				}
				for j := range row.Head {
					if row.Head[j] != heads[i][j] {
						t.Fatalf("row %d retained head[%d]=%d want independent polynomial evaluation %d", i, j, row.Head[j], heads[i][j])
					}
				}
			}
			for i, slot := range layout.SBoxInputSlots {
				got := heads[slot.Row-start][slot.Coeff]
				if got != uint64(trace.SBoxInputs[i].Input) {
					t.Fatalf("S-box slot %d=%d want %d", i, got, trace.SBoxInputs[i].Input)
				}
			}
			for i, slot := range layout.NonceBits {
				got := heads[slot.Row-start][slot.Coeff]
				if got != uint64(bits[i]) {
					t.Fatalf("nonce-bit slot %d=%d want %d", i, got, bits[i])
				}
			}
			for i, slot := range layout.FinalTagSlots {
				got := heads[slot.Row-start][slot.Coeff]
				lane := layout.FinalTagLanes[i]
				if got != uint64(trace.FinalTagState[lane]) {
					t.Fatalf("final-tag slot %d/lane %d=%d want %d", i, lane, got, trace.FinalTagState[lane])
				}
			}
			for i := layout.LogicalScalars; i < layout.PackedRows*layout.PackWidth; i++ {
				if got := heads[i/layout.PackWidth][i%layout.PackWidth]; got != 0 {
					t.Fatalf("padding scalar %d=%d want zero", i, got)
				}
			}
		})
	}
}

func TestPackPRFInputTraceRejectsUnsupportedTagWidth(t *testing.T) {
	ringQ, _, interp := inputTraceTestRingAndDomain(t)
	_, trace, bits := inputTraceTestWitness(t, "prf_params_tag10.json")
	trace.FinalTagState = trace.FinalTagState[:9]
	if _, err := packCanonicalPRFInputTraceRows(ringQ, 0, trace, bits, func(head []uint64) *ring.Poly {
		return interp.coeffPolyFromHead(ringQ, head)
	}); err == nil {
		t.Fatal("unsupported PRF output-width trace accepted")
	}
}

func TestPRFInputTraceLayoutRejectsDuplicateOrBridgeMetadata(t *testing.T) {
	ringQ, _, interp := inputTraceTestRingAndDomain(t)
	params, trace, bits := inputTraceTestWitness(t, "prf_params_tag10.json")
	packed, err := packCanonicalPRFInputTraceRows(ringQ, 0, trace, bits, func(head []uint64) *ring.Poly {
		return interp.coeffPolyFromHead(ringQ, head)
	})
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	mutated := clonePRFInputTraceLayout(packed.Layout)
	mutated.SBoxInputSlots[1] = mutated.SBoxInputSlots[0]
	if err := validatePRFInputTraceLayout(mutated, params.LenTag, len(packed.Rows)); err == nil {
		t.Fatal("duplicate input slot accepted")
	}
	mutated = clonePRFInputTraceLayout(packed.Layout)
	mutated.BridgeMatrices = 6
	if err := validatePRFInputTraceLayout(mutated, params.LenTag, len(packed.Rows)); err == nil {
		t.Fatal("alternate six-matrix bridge metadata accepted")
	}
	mutated = clonePRFInputTraceLayout(packed.Layout)
	mutated.NonceBits[1] = mutated.NonceBits[0]
	if err := validatePRFInputTraceLayout(mutated, params.LenTag, len(packed.Rows)); err == nil {
		t.Fatal("duplicate nonce-bit slot accepted")
	}
	mutated = clonePRFInputTraceLayout(packed.Layout)
	mutated.FinalTagLanes[0] = 0
	if err := validatePRFInputTraceLayout(mutated, params.LenTag, len(packed.Rows)); err == nil {
		t.Fatal("noncanonical omitted final-tag lane accepted")
	}
}

func TestPackTernarySourceRowsReduces96To48(t *testing.T) {
	ringQ, omega, interp := inputTraceTestRingAndDomain(t)
	q := ringQ.Modulus[0]
	sources := make([]intGenISISRowMaterial, 96)
	for row := range sources {
		head := make([]uint64, len(omega))
		for col := range head {
			value := int64((row+col)%3) - 1
			head[col] = liftToField(q, value)
		}
		sources[row] = intGenISISRowMaterial{Head: head, Poly: interp.coeffPolyFromHead(ringQ, head)}
	}
	carriers, layout, err := packTernarySourceRows(ringQ, omega, sources, interp, func(head []uint64) *ring.Poly {
		return interp.coeffPolyFromHead(ringQ, head)
	})
	if err != nil {
		t.Fatalf("pack ternary sources: %v", err)
	}
	if layout.SourceRows != 96 || layout.CarrierRows != 48 || len(carriers) != 48 || layout.PackWidth != 2 || layout.DecodeDegree != 8 || layout.MembershipDegree != 9 {
		t.Fatalf("ternary source geometry=%+v rows=%d", layout, len(carriers))
	}
	for carrier := range carriers {
		for col, code := range carriers[carrier].Head {
			a, b, err := decodeTernaryCarrier(code)
			if err != nil {
				t.Fatalf("decode carrier=%d col=%d: %v", carrier, col, err)
			}
			wantA := centeredLift(sources[2*carrier].Head[col], q)
			wantB := centeredLift(sources[2*carrier+1].Head[col], q)
			if a != wantA || b != wantB {
				t.Fatalf("carrier=%d col=%d decoded=(%d,%d) want=(%d,%d)", carrier, col, a, b, wantA, wantB)
			}
		}
	}
}

func TestIntGenISISPRFCarrierSlotsFollowSemanticKeyMap(t *testing.T) {
	semantic, err := intGenISISSemanticLayout(1024, credential.IntGenISISLiveBound)
	if err != nil {
		t.Fatalf("semantic layout: %v", err)
	}
	const carrierStart = 23
	slots, err := intGenISISPRFCarrierSourceSlots(
		semantic, carrierStart, 16, prfInputTracePackWidth, 1024,
	)
	if err != nil {
		t.Fatalf("derive PRF carrier slots: %v", err)
	}
	if len(slots) != credential.IntGenISISPRFCarrierDigitLen {
		t.Fatalf("carrier slots=%d want %d", len(slots), credential.IntGenISISPRFCarrierDigitLen)
	}
	for digit, slot := range slots {
		want := coeffSlot{Row: carrierStart + 14, Coeff: digit}
		if digit >= prfInputTracePackWidth {
			want = coeffSlot{Row: carrierStart + 15, Coeff: digit - prfInputTracePackWidth}
		}
		if slot != want {
			t.Fatalf("carrier digit %d slot=%+v want %+v", digit, slot, want)
		}
	}

	mutated := semantic
	mutated.Key = append([]credential.MessageSlot(nil), semantic.Key...)
	mutated.Key[1].Coeff++
	if _, err := intGenISISPRFCarrierSourceSlots(mutated, carrierStart, 16, prfInputTracePackWidth, 1024); err == nil {
		t.Fatal("misaligned low/high PRF trit pair accepted")
	}
}

func TestIntGenISISPRFCarrierCodesPackExactlyAsSemanticKey(t *testing.T) {
	ringQ, omega, interp := inputTraceTestRingAndDomain(t)
	semantic, err := intGenISISSemanticLayout(int(ringQ.N), credential.IntGenISISLiveBound)
	if err != nil {
		t.Fatalf("semantic layout: %v", err)
	}
	payload := make([]int64, credential.IntGenISISPayloadLen)
	keyTrits := make([]int64, credential.IntGenISISPRFKeyTritLen)
	for i := range keyTrits {
		keyTrits[i] = int64((5*i+1)%3) - 1
	}
	message, err := credential.EncodeSemanticMessage(semantic, payload, keyTrits)
	if err != nil {
		t.Fatalf("encode semantic message: %v", err)
	}
	wantKey, err := credential.PRFKeyFromSemanticMessage(semantic, message.M)
	if err != nil {
		t.Fatalf("derive semantic PRF key: %v", err)
	}

	sources := make([]intGenISISRowMaterial, int(ringQ.N)/len(omega))
	for row := range sources {
		head := make([]uint64, len(omega))
		for column := range head {
			head[column] = liftToField(ringQ.Modulus[0], message.M[0][row*len(omega)+column])
		}
		sources[row] = intGenISISRowMaterial{Head: head, Poly: interp.coeffPolyFromHead(ringQ, head)}
	}
	carriers, _, err := packTernarySourceRows(ringQ, omega, sources, interp, func(head []uint64) *ring.Poly {
		return interp.coeffPolyFromHead(ringQ, head)
	})
	if err != nil {
		t.Fatalf("pack semantic M carriers: %v", err)
	}
	slots, err := intGenISISPRFCarrierSourceSlots(semantic, 0, len(carriers), len(omega), int(ringQ.N))
	if err != nil {
		t.Fatalf("derive PRF carrier slots: %v", err)
	}
	gotKey := make([]int64, credential.IntGenISISPRFPoseidonKeyLen)
	for lane := range gotKey {
		pow := int64(1)
		for digit := 0; digit < credential.IntGenISISPRFCarrierDigitsPerLane; digit++ {
			slot := slots[lane*credential.IntGenISISPRFCarrierDigitsPerLane+digit]
			rawCode := carriers[slot.Row].Head[slot.Coeff]
			if rawCode >= uint64(credential.IntGenISISPRFCarrierBase) {
				t.Fatalf("lane/digit=%d/%d raw carrier code=%d outside [0,%d)", lane, digit, rawCode, credential.IntGenISISPRFCarrierBase)
			}
			gotKey[lane] += int64(rawCode) * pow
			pow *= credential.IntGenISISPRFCarrierBase
		}
		if gotKey[lane] != wantKey[lane] {
			t.Fatalf("PRF lane %d from raw carriers=%d want semantic key=%d", lane, gotKey[lane], wantKey[lane])
		}
	}
}

func TestPRFCarrierLinkageFKEvaluatorsAgreeWithoutOffset(t *testing.T) {
	ringQ, omega, _ := inputTraceTestRingAndDomain(t)
	params, _, _ := inputTraceTestWitness(t, "prf_params_tag10.json")
	const payloadStart = 16
	payload, err := canonicalPRFInputTraceLayout(payloadStart, params.LenTag)
	if err != nil {
		t.Fatalf("canonical PRF payload: %v", err)
	}
	keySources := make([]coeffSlot, credential.IntGenISISPRFCarrierDigitLen)
	for digit := range keySources {
		keySources[digit] = coeffSlot{Row: 14, Coeff: digit}
		if digit >= prfInputTracePackWidth {
			keySources[digit] = coeffSlot{Row: 15, Coeff: digit - prfInputTracePackWidth}
		}
	}
	witnessRows := payload.StartRow + payload.PackedRows
	tag := make([]int64, params.LenTag)
	for i := range tag {
		tag[i] = int64(71 + i)
	}
	relation, err := newPRFInputTraceRelation(
		ringQ.Modulus[0], params, payload, keySources, tag, omega, witnessRows,
	)
	if err != nil {
		t.Fatalf("PRF relation: %v", err)
	}

	rowsF := make([]uint64, witnessRows)
	for row := range rowsF {
		rowsF[row] = uint64(17*row+5) % relation.Q
	}
	const x = uint64(97)
	for lane := 0; lane < credential.IntGenISISPRFPoseidonKeyLen; lane++ {
		got, err := relation.evalRefF(x, rowsF, prf.InputTraceRef{Kind: prf.InputTraceRefKey, Index: lane}, 1)
		if err != nil {
			t.Fatalf("evaluate F key lane %d: %v", lane, err)
		}
		want, pow := uint64(0), uint64(1)
		for digit := 0; digit < credential.IntGenISISPRFCarrierDigitsPerLane; digit++ {
			slot := keySources[lane*credential.IntGenISISPRFCarrierDigitsPerLane+digit]
			selected := modMul(evalPoly(relation.Lagrange[slot.Coeff], x, relation.Q), rowsF[slot.Row], relation.Q)
			want = modAdd(want, modMul(pow, selected, relation.Q), relation.Q)
			pow = modMul(pow, uint64(credential.IntGenISISPRFCarrierBase), relation.Q)
		}
		if got != want {
			t.Fatalf("F key lane %d=%d want raw base-9 carrier linkage %d", lane, got, want)
		}
	}
	// Isolate one residual per key lane so the cross-evaluator comparison below
	// cannot hide a linkage error through cancellation elsewhere in Poseidon.
	relation.Constraints = make([]prf.InputTraceConstraint, credential.IntGenISISPRFPoseidonKeyLen)
	for lane := range relation.Constraints {
		relation.Constraints[lane] = prf.InputTraceConstraint{
			Label: "test_raw_carrier_key",
			Terms: []prf.InputTraceTerm{{
				Coeff: 1,
				Power: 1,
				Ref:   prf.InputTraceRef{Kind: prf.InputTraceRefKey, Index: lane},
			}},
		}
	}
	relation.KPlan, err = newPRFInputTraceKPlan(relation)
	if err != nil {
		t.Fatalf("compile isolated PRF carrier K plan: %v", err)
	}

	fieldProfile, ok := kf.LookupSmallWoodFieldProfile(relation.Q, 7)
	if !ok {
		t.Fatal("missing theta-7 SmallWood field profile")
	}
	K, _, err := fieldProfile.Validate(omega)
	if err != nil {
		t.Fatalf("validate SmallWood field: %v", err)
	}
	rowsK := make([]kf.Elem, len(rowsF))
	for i := range rowsF {
		rowsK[i] = K.EmbedF(rowsF[i])
	}
	_, aggregateF, err := relation.Evaluator([]uint64{x})(0, rowsF)
	if err != nil {
		t.Fatalf("evaluate F relation: %v", err)
	}
	kEvaluator, err := relation.KEvaluator(K)
	if err != nil {
		t.Fatalf("build K evaluator: %v", err)
	}
	_, aggregateK, err := kEvaluator(K.EmbedF(x), rowsK)
	if err != nil {
		t.Fatalf("evaluate K relation: %v", err)
	}
	intoEvaluator, err := relation.KIntoEvaluator(K)
	if err != nil {
		t.Fatalf("build K Into evaluator: %v", err)
	}
	aggregateInto := makeKElementBuffer(intoEvaluator.AggregateCount, K.Theta)
	if err := intoEvaluator.EvalInto(K.EmbedF(x), rowsK, aggregateInto, intoEvaluator.NewScratch()); err != nil {
		t.Fatalf("evaluate K Into relation: %v", err)
	}
	if len(aggregateF) != len(aggregateK) || len(aggregateF) != len(aggregateInto) {
		t.Fatalf("aggregate widths F/K/Into=%d/%d/%d", len(aggregateF), len(aggregateK), len(aggregateInto))
	}
	for i := range aggregateF {
		want := K.EmbedF(aggregateF[i])
		if !elemEqual(K, aggregateK[i], want) {
			t.Fatalf("K aggregate %d does not match F evaluation", i)
		}
		if !elemEqual(K, aggregateInto[i], want) {
			t.Fatalf("K Into aggregate %d does not match F evaluation", i)
		}
	}

	duplicate := append([]coeffSlot(nil), keySources...)
	duplicate[1] = duplicate[0]
	if _, err := newPRFInputTraceRelation(
		ringQ.Modulus[0], params, payload, duplicate, tag, omega, witnessRows,
	); err == nil {
		t.Fatal("duplicate PRF carrier source accepted")
	}
}
