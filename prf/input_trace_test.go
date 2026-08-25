package prf

import "testing"

func inputTraceFixture(t *testing.T, paramsFile string) (*Params, []Elem, Elem, [4]Elem, []Elem, *InputTrace, *InputTraceIR) {
	t.Helper()
	params, err := loadEmbeddedParamsForTest(paramsFile)
	if err != nil {
		t.Fatalf("load %s: %v", paramsFile, err)
	}
	key := make([]Elem, params.LenKey)
	for i := range key {
		key[i] = Elem((17 + 29*i) % int(params.Q))
	}
	nonce := Elem(11)
	bits := [4]Elem{1, 1, 0, 1}
	tag, err := TagNonce(key, nonce, params)
	if err != nil {
		t.Fatalf("tag: %v", err)
	}
	trace, err := TraceInputWitnessNonce(key, nonce, params)
	if err != nil {
		t.Fatalf("input trace: %v", err)
	}
	ir, err := BuildInputTraceIR(params)
	if err != nil {
		t.Fatalf("build IR: %v", err)
	}
	return params, key, nonce, bits, tag, trace, ir
}

func requireAllInputTraceResidualsZero(t *testing.T, residuals []Elem) {
	t.Helper()
	for i, value := range residuals {
		if value != 0 {
			t.Fatalf("residual[%d]=%d want 0", i, value)
		}
	}
}

func requireSomeInputTraceResidualNonzero(t *testing.T, residuals []Elem, label string) {
	t.Helper()
	for _, value := range residuals {
		if value != 0 {
			return
		}
	}
	t.Fatalf("%s tamper left every residual zero", label)
}

func cloneInputTrace(src *InputTrace) *InputTrace {
	if src == nil {
		return nil
	}
	out := &InputTrace{
		SBoxInputs:    append([]InputTraceSBox(nil), src.SBoxInputs...),
		FinalTagState: append([]Elem(nil), src.FinalTagState...),
	}
	return out
}

func TestInputTraceGeometry(t *testing.T) {
	for _, tc := range []struct {
		file        string
		wantTag     int
		wantPayload int
	}{
		{"prf_params_tag10.json", 10, 189},
		{"prf_params_tag13.json", 13, 192},
	} {
		t.Run(tc.file, func(t *testing.T) {
			_, key, nonce, bits, tag, trace, ir := inputTraceFixture(t, tc.file)
			if got := len(trace.SBoxInputs); got != 179 {
				t.Fatalf("S-box inputs=%d want 179", got)
			}
			if got := len(trace.FinalTagState); got != tc.wantTag {
				t.Fatalf("final tag state=%d want %d", got, tc.wantTag)
			}
			if ir.SBoxCount != 179 || ir.TagCount != tc.wantTag || ir.PayloadScalars != tc.wantPayload {
				t.Fatalf("IR geometry count/tag/payload=%d/%d/%d", ir.SBoxCount, ir.TagCount, ir.PayloadScalars)
			}
			if got := len(ir.Constraints); got != 179+2*tc.wantTag {
				t.Fatalf("constraints=%d want %d", got, 179+2*tc.wantTag)
			}
			residuals, err := ir.EvaluateNonce(key, nonce, bits, trace, tag)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			requireAllInputTraceResidualsZero(t, residuals)
		})
	}
}

func TestNonceEntryPointsUseExactlyElevenZeroLanesAndOneNonce(t *testing.T) {
	params, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]Elem, params.LenKey)
	for i := range key {
		key[i] = Elem(17 + 29*i)
	}
	for nonce := Elem(0); nonce < NonceSpaceSize; nonce++ {
		trailing := make([]Elem, params.LenNonce)
		trailing[FixedZeroLaneCount] = nonce
		wantTag, err := tag(key, trailing, params)
		if err != nil {
			t.Fatalf("generic tag nonce %d: %v", nonce, err)
		}
		gotTag, err := TagNonce(key, nonce, params)
		if err != nil {
			t.Fatalf("nonce tag %d: %v", nonce, err)
		}
		if len(gotTag) != len(wantTag) {
			t.Fatalf("nonce %d tag length=%d want %d", nonce, len(gotTag), len(wantTag))
		}
		for i := range wantTag {
			if gotTag[i] != wantTag[i] {
				t.Fatalf("nonce %d tag[%d]=%d want %d", nonce, i, gotTag[i], wantTag[i])
			}
		}
		wantTrace, err := traceInputWitness(key, trailing, params)
		if err != nil {
			t.Fatalf("generic trace nonce %d: %v", nonce, err)
		}
		gotTrace, err := TraceInputWitnessNonce(key, nonce, params)
		if err != nil {
			t.Fatalf("nonce trace %d: %v", nonce, err)
		}
		if len(gotTrace.SBoxInputs) != len(wantTrace.SBoxInputs) || len(gotTrace.FinalTagState) != len(wantTrace.FinalTagState) {
			t.Fatalf("nonce %d trace geometry changed", nonce)
		}
		for i := range wantTrace.SBoxInputs {
			if gotTrace.SBoxInputs[i] != wantTrace.SBoxInputs[i] {
				t.Fatalf("nonce %d S-box input[%d] changed", nonce, i)
			}
		}
		for i := range wantTrace.FinalTagState {
			if gotTrace.FinalTagState[i] != wantTrace.FinalTagState[i] {
				t.Fatalf("nonce %d final state[%d] changed", nonce, i)
			}
		}
	}
	if _, err := TagNonce(key, NonceSpaceSize, params); err == nil {
		t.Fatal("nonce 16 was accepted by TagNonce")
	}
	if _, err := TraceInputWitnessNonce(key, NonceSpaceSize, params); err == nil {
		t.Fatal("nonce 16 was accepted by TraceInputWitnessNonce")
	}
}

func TestInputTraceBindsEveryReusedSource(t *testing.T) {
	params, key, nonce, bits, tag, trace, ir := inputTraceFixture(t, "prf_params_tag13.json")
	evaluate := func(k []Elem, n Elem, b [4]Elem, tr *InputTrace, publicTag []Elem) []Elem {
		residuals, err := ir.EvaluateNonce(k, n, b, tr, publicTag)
		if err != nil {
			t.Fatalf("evaluate tamper: %v", err)
		}
		return residuals
	}
	for i := range key {
		mutated := append([]Elem(nil), key...)
		mutated[i] = Elem((uint64(mutated[i]) + 1) % params.Q)
		requireSomeInputTraceResidualNonzero(t, evaluate(mutated, nonce, bits, trace, tag), "key")
	}
	mutatedNonce := Elem((uint64(nonce) + 1) % NonceSpaceSize)
	requireSomeInputTraceResidualNonzero(t, evaluate(key, mutatedNonce, bits, trace, tag), "nonce")
	for i := range bits {
		mutated := bits
		mutated[i] ^= 1
		requireSomeInputTraceResidualNonzero(t, evaluate(key, nonce, mutated, trace, tag), "nonce bit")
	}
	for i := range tag {
		mutated := append([]Elem(nil), tag...)
		mutated[i] = Elem((uint64(mutated[i]) + 1) % params.Q)
		requireSomeInputTraceResidualNonzero(t, evaluate(key, nonce, bits, trace, mutated), "public tag")
	}
}

func TestInputTraceBindsEveryCommittedPayloadScalar(t *testing.T) {
	params, key, nonce, bits, tag, trace, ir := inputTraceFixture(t, "prf_params_tag10.json")
	for i := range trace.SBoxInputs {
		mutated := cloneInputTrace(trace)
		mutated.SBoxInputs[i].Input = Elem((uint64(mutated.SBoxInputs[i].Input) + 1) % params.Q)
		residuals, err := ir.EvaluateNonce(key, nonce, bits, mutated, tag)
		if err != nil {
			t.Fatalf("S-box tamper %d: %v", i, err)
		}
		requireSomeInputTraceResidualNonzero(t, residuals, "S-box input")
	}
	for i := range trace.FinalTagState {
		mutated := cloneInputTrace(trace)
		mutated.FinalTagState[i] = Elem((uint64(mutated.FinalTagState[i]) + 1) % params.Q)
		residuals, err := ir.EvaluateNonce(key, nonce, bits, mutated, tag)
		if err != nil {
			t.Fatalf("final-tag tamper %d: %v", i, err)
		}
		requireSomeInputTraceResidualNonzero(t, residuals, "final tag state")
	}
}

func TestInputTraceDegreeLemma(t *testing.T) {
	params, _, _, _, _, _, ir := inputTraceFixture(t, "prf_params_tag13.json")
	if params.D != 3 || ir.MaxWitnessDegree != 3 {
		t.Fatalf("S-box/IR degrees=%d/%d want 3/3", params.D, ir.MaxWitnessDegree)
	}
	sawCube := false
	for _, constraint := range ir.Constraints {
		for _, term := range constraint.Terms {
			switch term.Power {
			case 1:
			case 3:
				sawCube = true
			default:
				t.Fatalf("constraint %q contains unsupported witness power %d", constraint.Label, term.Power)
			}
		}
	}
	if !sawCube {
		t.Fatal("input-trace IR contains no cubic term")
	}
}

func TestInputTraceRejectsNonCanonicalScheduleAndFieldValues(t *testing.T) {
	params, key, nonce, bits, tag, trace, ir := inputTraceFixture(t, "prf_params_tag10.json")
	mutated := cloneInputTrace(trace)
	mutated.SBoxInputs[0].Lane++
	if _, err := ir.EvaluateNonce(key, nonce, bits, mutated, tag); err == nil {
		t.Fatal("noncanonical S-box schedule accepted")
	}
	mutated = cloneInputTrace(trace)
	mutated.SBoxInputs[0].Input = Elem(params.Q)
	if _, err := ir.EvaluateNonce(key, nonce, bits, mutated, tag); err == nil {
		t.Fatal("noncanonical S-box field value accepted")
	}
}
