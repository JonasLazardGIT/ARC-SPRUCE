package prf

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"math"
	"sync"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

// InputTraceSBox records the input of one executed Poseidon S-box.  Entries
// are ordered by round, then lane.  A full round contributes T entries and an
// internal round contributes the lane-zero entry.
type InputTraceSBox struct {
	Round int
	Lane  int
	Input Elem
}

// InputTrace contains only the nonlinear inputs plus the pre-feed-forward
// final tag lanes.  The key, trailing zero lanes, nonce, and nonce bits
// remain in their already-authenticated source rows and are not duplicated.
type InputTrace struct {
	SBoxInputs    []InputTraceSBox
	FinalTagState []Elem
}

// InputTraceRefKind names a scalar source in the semantic relation IR.
type InputTraceRefKind uint8

// Input-trace reference kinds form a closed set of relation sources.
const (
	InputTraceRefKey InputTraceRefKind = iota
	InputTraceRefNonce
	InputTraceRefSBoxInput
	InputTraceRefFinalTagState
	InputTraceRefPublicTag
)

// InputTraceRef identifies one scalar source.  Index is relative to Kind.
type InputTraceRef struct {
	Kind  InputTraceRefKind
	Index int
}

// InputTraceTerm is coeff*source^power. The input-trace IR permits powers one
// and three; in particular a selector is never cubed with its source.
type InputTraceTerm struct {
	Ref   InputTraceRef
	Coeff Elem
	Power uint8
}

// InputTraceConstraint is a scalar polynomial that must evaluate to zero.
type InputTraceConstraint struct {
	Label    string
	Constant Elem
	Terms    []InputTraceTerm
}

// InputTraceIR is the single semantic description consumed by input-trace
// witness tests, the formal-Q compiler, and the verifier evaluator. Its
// witness-variable degree is three.
type InputTraceIR struct {
	Q                uint64
	KeyCount         int
	NonceCount       int
	SBoxCount        int
	TagCount         int
	PayloadScalars   int
	MaxWitnessDegree int
	Constraints      []InputTraceConstraint
	Schedule         []InputTraceSBox
}

// inputTraceIRCache stores only private immutable IRs.  BuildInputTraceIR
// always returns a deep copy, so callers cannot poison a later construction by
// modifying exported slices in InputTraceIR.  A ready channel provides
// duplicate-build suppression without holding the cache lock during the
// relatively expensive symbolic construction.
type inputTraceIRCacheEntry struct {
	ready chan struct{}
	ir    *InputTraceIR
	err   error
}

var inputTraceIRCache = struct {
	sync.Mutex
	entries map[[sha256.Size]byte]*inputTraceIRCacheEntry
}{entries: make(map[[sha256.Size]byte]*inputTraceIRCacheEntry, 2)}

var retainedInputTraceIdentities = sync.OnceValues(func() (map[[sha256.Size]byte]EmbeddedProfileID, error) {
	profiles := []EmbeddedProfileID{EmbeddedProfileTag10, EmbeddedProfileTag13}
	identities := make(map[[sha256.Size]byte]EmbeddedProfileID, len(profiles))
	for _, profile := range profiles {
		params, _, err := LoadEmbeddedParams(profile)
		if err != nil {
			return nil, fmt.Errorf("load retained input-trace profile %q: %w", profile, err)
		}
		digest := inputTraceParamsDigestValidated(params)
		if prior, exists := identities[digest]; exists {
			return nil, fmt.Errorf("retained input-trace profiles %q and %q share one identity", prior, profile)
		}
		identities[digest] = profile
	}
	return identities, nil
})

func cloneInputTraceParams(src *Params) *Params {
	if src == nil {
		return nil
	}
	out := *src
	cloneMatrix := func(matrix [][]uint64) [][]uint64 {
		cloned := make([][]uint64, len(matrix))
		for i := range matrix {
			cloned[i] = append([]uint64(nil), matrix[i]...)
		}
		return cloned
	}
	out.ME = cloneMatrix(src.ME)
	out.MI = cloneMatrix(src.MI)
	out.CExt = cloneMatrix(src.CExt)
	out.CInt = append([]uint64(nil), src.CInt...)
	return &out
}

func cloneInputTraceIR(src *InputTraceIR) *InputTraceIR {
	if src == nil {
		return nil
	}
	out := *src
	out.Constraints = make([]InputTraceConstraint, len(src.Constraints))
	for i := range src.Constraints {
		out.Constraints[i] = src.Constraints[i]
		out.Constraints[i].Terms = append([]InputTraceTerm(nil), src.Constraints[i].Terms...)
	}
	out.Schedule = append([]InputTraceSBox(nil), src.Schedule...)
	return &out
}

func inputTraceDigestUint64(h hash.Hash, value uint64) {
	var encoded [8]byte
	binary.LittleEndian.PutUint64(encoded[:], value)
	_, _ = h.Write(encoded[:])
}

func inputTraceDigestMatrix(h hash.Hash, matrix [][]uint64) {
	inputTraceDigestUint64(h, uint64(len(matrix)))
	for i := range matrix {
		inputTraceDigestUint64(h, uint64(len(matrix[i])))
		for _, value := range matrix[i] {
			inputTraceDigestUint64(h, value)
		}
	}
}

func inputTraceParamsDigestValidated(params *Params) [sha256.Size]byte {
	h := sha256.New()
	frame, _ := protocolid.SemanticFrame(protocolid.SemanticPRFInputTraceCache)
	_, _ = h.Write(frame)
	for _, value := range []uint64{
		params.Q,
		params.D,
		uint64(params.LenKey),
		uint64(params.LenNonce),
		uint64(params.LenTag),
		uint64(params.RF),
		uint64(params.RP),
		math.Float64bits(params.SecPermBits),
		math.Float64bits(params.SecTruncBound),
	} {
		inputTraceDigestUint64(h, value)
	}
	inputTraceDigestMatrix(h, params.ME)
	inputTraceDigestMatrix(h, params.MI)
	inputTraceDigestMatrix(h, params.CExt)
	inputTraceDigestUint64(h, uint64(len(params.CInt)))
	for _, value := range params.CInt {
		inputTraceDigestUint64(h, value)
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// InputTraceParamsDigest returns the cache identity of the complete PRF
// parameter set.  It includes security metadata as well as every matrix and
// round constant, so two distinct validated profiles cannot alias merely
// because their public geometry is equal.
func InputTraceParamsDigest(params *Params) ([sha256.Size]byte, error) {
	snapshot := cloneInputTraceParams(params)
	if snapshot == nil {
		return [sha256.Size]byte{}, fmt.Errorf("nil params")
	}
	if err := snapshot.Validate(); err != nil {
		return [sha256.Size]byte{}, err
	}
	if snapshot.D != 3 {
		return [sha256.Size]byte{}, fmt.Errorf("input-trace relation requires cubic S-box exponent 3, got %d", snapshot.D)
	}
	return inputTraceParamsDigestValidated(snapshot), nil
}

func cachedInputTraceIR(params *Params) (*InputTraceIR, error) {
	snapshot := cloneInputTraceParams(params)
	if snapshot == nil {
		return nil, fmt.Errorf("nil params")
	}
	if err := snapshot.Validate(); err != nil {
		return nil, err
	}
	if snapshot.D != 3 {
		return nil, fmt.Errorf("input-trace relation requires cubic S-box exponent 3, got %d", snapshot.D)
	}
	key := inputTraceParamsDigestValidated(snapshot)
	identities, err := retainedInputTraceIdentities()
	if err != nil {
		return nil, err
	}
	if _, retained := identities[key]; !retained {
		return nil, fmt.Errorf("input-trace parameters are not one of the retained embedded profiles")
	}

	inputTraceIRCache.Lock()
	if entry := inputTraceIRCache.entries[key]; entry != nil {
		inputTraceIRCache.Unlock()
		<-entry.ready
		return entry.ir, entry.err
	}
	entry := &inputTraceIRCacheEntry{ready: make(chan struct{})}
	inputTraceIRCache.entries[key] = entry
	inputTraceIRCache.Unlock()

	entry.ir, entry.err = buildInputTraceIRUncached(snapshot)
	close(entry.ready)
	return entry.ir, entry.err
}

type inputTraceExpr struct {
	constant Elem
	terms    map[inputTraceExprKey]Elem
}

type inputTraceExprKey struct {
	ref   InputTraceRef
	power uint8
}

func inputTraceRefExpr(ref InputTraceRef, power uint8) inputTraceExpr {
	return inputTraceExpr{terms: map[inputTraceExprKey]Elem{{ref: ref, power: power}: 1}}
}

func inputTraceConstExpr(c Elem) inputTraceExpr {
	return inputTraceExpr{constant: c, terms: make(map[inputTraceExprKey]Elem)}
}

func inputTraceCloneExpr(src inputTraceExpr) inputTraceExpr {
	out := inputTraceExpr{constant: src.constant, terms: make(map[inputTraceExprKey]Elem, len(src.terms))}
	for key, value := range src.terms {
		out.terms[key] = value
	}
	return out
}

func inputTraceAddExpr(f field, a, b inputTraceExpr) inputTraceExpr {
	out := inputTraceCloneExpr(a)
	out.constant = f.add(out.constant, b.constant)
	for key, value := range b.terms {
		out.terms[key] = f.add(out.terms[key], value)
		if out.terms[key] == 0 {
			delete(out.terms, key)
		}
	}
	return out
}

func inputTraceScaleExpr(f field, src inputTraceExpr, scalar Elem) inputTraceExpr {
	out := inputTraceExpr{constant: f.mul(src.constant, scalar), terms: make(map[inputTraceExprKey]Elem, len(src.terms))}
	for key, value := range src.terms {
		if scaled := f.mul(value, scalar); scaled != 0 {
			out.terms[key] = scaled
		}
	}
	return out
}

func inputTraceNeg(f field, value Elem) Elem {
	if value == 0 {
		return 0
	}
	return Elem(f.q - uint64(value))
}

func inputTraceConstraintFromExpr(label string, expr inputTraceExpr) InputTraceConstraint {
	out := InputTraceConstraint{Label: label, Constant: expr.constant, Terms: make([]InputTraceTerm, 0, len(expr.terms))}
	// Map iteration order does not become transcript state: BuildInputTraceIR
	// normalizes the terms before returning.
	for key, coeff := range expr.terms {
		out.Terms = append(out.Terms, InputTraceTerm{Ref: key.ref, Coeff: coeff, Power: key.power})
	}
	return out
}

func inputTraceRefLess(a, b InputTraceTerm) bool {
	if a.Ref.Kind != b.Ref.Kind {
		return a.Ref.Kind < b.Ref.Kind
	}
	if a.Ref.Index != b.Ref.Index {
		return a.Ref.Index < b.Ref.Index
	}
	return a.Power < b.Power
}

func inputTraceSortTerms(terms []InputTraceTerm) {
	for i := 1; i < len(terms); i++ {
		for j := i; j > 0 && inputTraceRefLess(terms[j], terms[j-1]); j-- {
			terms[j], terms[j-1] = terms[j-1], terms[j]
		}
	}
}

// InputTraceSBoxCount returns the exact number of S-box inputs committed by the
// input-trace relation: RF*T + RP.  The shipped T=20, RF=8, RP=19 profiles
// therefore commit 179 inputs.
func InputTraceSBoxCount(params *Params) (int, error) {
	if params == nil {
		return 0, fmt.Errorf("nil params")
	}
	if err := params.Validate(); err != nil {
		return 0, err
	}
	if params.D != 3 {
		return 0, fmt.Errorf("input-trace relation requires cubic S-box exponent 3, got %d", params.D)
	}
	return params.RF*params.T() + params.RP, nil
}

func traceInputWitness(key, nonce []Elem, params *Params) (*InputTrace, error) {
	if params == nil {
		return nil, fmt.Errorf("nil params")
	}
	if _, err := InputTraceSBoxCount(params); err != nil {
		return nil, err
	}
	state, err := concatKeyNonce(key, nonce, params)
	if err != nil {
		return nil, err
	}
	for i, value := range state {
		if uint64(value) >= params.Q {
			return nil, fmt.Errorf("initial state lane %d=%d is not canonical modulo %d", i, value, params.Q)
		}
	}
	f := newField(params.Q)
	tmp := make([]Elem, params.T())
	next := make([]Elem, params.T())
	count, _ := InputTraceSBoxCount(params)
	out := &InputTrace{SBoxInputs: make([]InputTraceSBox, 0, count)}
	for round := 0; round < params.RF+params.RP; round++ {
		if isFullRound(params, round) {
			extRound := fullRoundIndex(params, round)
			for lane := 0; lane < params.T(); lane++ {
				in := f.add(state[lane], Elem(params.CExt[extRound][lane]%params.Q))
				out.SBoxInputs = append(out.SBoxInputs, InputTraceSBox{Round: round, Lane: lane, Input: in})
				tmp[lane] = f.mul(f.mul(in, in), in)
			}
			matVec(next, params.ME, tmp, f)
			copy(state, next)
			continue
		}
		internalRound := round - params.RF/2
		in := f.add(state[0], Elem(params.CInt[internalRound]%params.Q))
		out.SBoxInputs = append(out.SBoxInputs, InputTraceSBox{Round: round, Lane: 0, Input: in})
		tmp[0] = f.mul(f.mul(in, in), in)
		copy(tmp[1:], state[1:])
		matVec(next, params.MI, tmp, f)
		copy(state, next)
	}
	out.FinalTagState = append([]Elem(nil), state[:params.LenTag]...)
	if len(out.SBoxInputs) != count {
		return nil, fmt.Errorf("input-trace inputs=%d want %d", len(out.SBoxInputs), count)
	}
	return out, nil
}

// TraceInputWitnessNonce accepts the presentation input shape: eleven fixed
// zero lanes followed by one hidden nonce lane.
func TraceInputWitnessNonce(key []Elem, nonce Elem, params *Params) (*InputTrace, error) {
	if params == nil || params.LenNonce != FixedZeroLaneCount+1 {
		return nil, fmt.Errorf("input-trace PRF requires %d trailing-state lanes", FixedZeroLaneCount+1)
	}
	if uint64(nonce) >= NonceSpaceSize {
		return nil, fmt.Errorf("nonce %d is outside [0,%d)", nonce, NonceSpaceSize)
	}
	input := make([]Elem, FixedZeroLaneCount+1)
	input[FixedZeroLaneCount] = nonce
	return traceInputWitness(key, input, params)
}

// BuildInputTraceIR returns the recurrence constraints for one semantic IR.
// Symbolic construction is cached by the complete parameter digest, while the
// returned value is a deep copy, so caller mutation cannot affect cache-owned
// slices.
func BuildInputTraceIR(params *Params) (*InputTraceIR, error) {
	ir, err := cachedInputTraceIR(params)
	if err != nil {
		return nil, err
	}
	return cloneInputTraceIR(ir), nil
}

// buildInputTraceIRUncached performs the expensive symbolic construction.
// Its result becomes cache-owned and must never be returned directly.
func buildInputTraceIRUncached(params *Params) (*InputTraceIR, error) {
	count, err := InputTraceSBoxCount(params)
	if err != nil {
		return nil, err
	}
	f := newField(params.Q)
	state := make([]inputTraceExpr, params.T())
	original := make([]InputTraceRef, params.T())
	for lane := 0; lane < params.T(); lane++ {
		ref := InputTraceRef{Kind: InputTraceRefNonce, Index: lane - params.LenKey}
		if lane < params.LenKey {
			ref = InputTraceRef{Kind: InputTraceRefKey, Index: lane}
		}
		original[lane] = ref
		state[lane] = inputTraceRefExpr(ref, 1)
	}
	constraints := make([]InputTraceConstraint, 0, count+2*params.LenTag)
	schedule := make([]InputTraceSBox, 0, count)
	nextInput := 0
	for round := 0; round < params.RF+params.RP; round++ {
		var active []int
		var constants []uint64
		var mds [][]uint64
		if isFullRound(params, round) {
			extRound := fullRoundIndex(params, round)
			active = make([]int, params.T())
			constants = make([]uint64, params.T())
			for lane := range active {
				active[lane] = lane
				constants[lane] = params.CExt[extRound][lane]
			}
			mds = params.ME
		} else {
			internalRound := round - params.RF/2
			active = []int{0}
			constants = []uint64{params.CInt[internalRound]}
			mds = params.MI
		}
		preMDS := make([]inputTraceExpr, params.T())
		for lane := range state {
			preMDS[lane] = inputTraceCloneExpr(state[lane])
		}
		for pos, lane := range active {
			ref := InputTraceRef{Kind: InputTraceRefSBoxInput, Index: nextInput}
			lhs := inputTraceRefExpr(ref, 1)
			lhs = inputTraceAddExpr(f, lhs, inputTraceScaleExpr(f, state[lane], inputTraceNeg(f, 1)))
			lhs = inputTraceAddExpr(f, lhs, inputTraceConstExpr(inputTraceNeg(f, Elem(constants[pos]%params.Q))))
			constraints = append(constraints, inputTraceConstraintFromExpr(fmt.Sprintf("sbox_input[%d].r%d.l%d", nextInput, round, lane), lhs))
			schedule = append(schedule, InputTraceSBox{Round: round, Lane: lane})
			preMDS[lane] = inputTraceRefExpr(ref, 3)
			nextInput++
		}
		nextState := make([]inputTraceExpr, params.T())
		for row := 0; row < params.T(); row++ {
			nextState[row] = inputTraceConstExpr(0)
			for col := 0; col < params.T(); col++ {
				nextState[row] = inputTraceAddExpr(f, nextState[row], inputTraceScaleExpr(f, preMDS[col], Elem(mds[row][col]%params.Q)))
			}
		}
		state = nextState
	}
	if nextInput != count {
		return nil, fmt.Errorf("input-trace IR inputs=%d want %d", nextInput, count)
	}
	for lane := 0; lane < params.LenTag; lane++ {
		finalRef := InputTraceRef{Kind: InputTraceRefFinalTagState, Index: lane}
		finalRelation := inputTraceRefExpr(finalRef, 1)
		finalRelation = inputTraceAddExpr(f, finalRelation, inputTraceScaleExpr(f, state[lane], inputTraceNeg(f, 1)))
		constraints = append(constraints, inputTraceConstraintFromExpr(fmt.Sprintf("final_mds[%d]", lane), finalRelation))

		publicRelation := inputTraceRefExpr(InputTraceRef{Kind: InputTraceRefPublicTag, Index: lane}, 1)
		publicRelation = inputTraceAddExpr(f, publicRelation, inputTraceScaleExpr(f, inputTraceRefExpr(finalRef, 1), inputTraceNeg(f, 1)))
		publicRelation = inputTraceAddExpr(f, publicRelation, inputTraceScaleExpr(f, inputTraceRefExpr(original[lane], 1), inputTraceNeg(f, 1)))
		constraints = append(constraints, inputTraceConstraintFromExpr(fmt.Sprintf("feed_forward_tag[%d]", lane), publicRelation))
	}
	for i := range constraints {
		inputTraceSortTerms(constraints[i].Terms)
	}
	return &InputTraceIR{
		Q:                params.Q,
		KeyCount:         params.LenKey,
		NonceCount:       params.LenNonce,
		SBoxCount:        count,
		TagCount:         params.LenTag,
		PayloadScalars:   count + params.LenTag,
		MaxWitnessDegree: 3,
		Constraints:      constraints,
		Schedule:         schedule,
	}, nil
}
