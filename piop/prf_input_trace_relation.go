package piop

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/boundedcache"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// prfInputTraceRelation is the PIOP rendering of prf.InputTraceIR.  It is
// intentionally witness independent: the same instance is used to construct
// formal prover polynomials and to replay them in F_q and K.
type prfInputTraceRelation struct {
	Q               uint64
	IR              *prf.InputTraceIR
	Payload         *prfInputTraceLayout
	KeySourceSlots  []coeffSlot
	Tag             []uint64
	Omega           []uint64
	Lagrange        [][]uint64
	Constraints     []prf.InputTraceConstraint
	BooleanBitSlots [4]coeffSlot
	KPlan           *prfInputTraceKPlan
}

// prfInputTraceStatic contains the expensive, statement-independent part of
// the relation.  Values stored here are private and immutable after
// protocol; relation instances share them and keep only public inputs and
// witness-layout bindings of their own.
type prfInputTraceStatic struct {
	IR          *prf.InputTraceIR
	Lagrange    [][]uint64
	Constraints []prf.InputTraceConstraint
}

type prfInputTraceStaticKey struct {
	params [sha256.Size]byte
	omega  [sha256.Size]byte
}

type prfInputTraceStaticEntry struct {
	static *prfInputTraceStatic
	err    error
}

const prfInputTraceStaticCacheCapacity = 16

var prfInputTraceStaticCache = boundedcache.New[prfInputTraceStaticKey, *prfInputTraceStaticEntry](prfInputTraceStaticCacheCapacity)

func prfInputTraceOmegaDigest(omega []uint64) ([sha256.Size]byte, error) {
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticPRFInputOmega)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("frame PRF input omega: %w", err)
	}
	_, _ = h.Write(frame)
	var encoded [8]byte
	binary.LittleEndian.PutUint64(encoded[:], uint64(len(omega)))
	_, _ = h.Write(encoded[:])
	for _, value := range omega {
		binary.LittleEndian.PutUint64(encoded[:], value)
		_, _ = h.Write(encoded[:])
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func preparePRFInputTraceStatic(params *prf.Params, omega []uint64) (*prfInputTraceStatic, error) {
	omegaSnapshot := append([]uint64(nil), omega...)
	paramsDigest, err := prf.InputTraceParamsDigest(params)
	if err != nil {
		return nil, err
	}
	omegaDigest, err := prfInputTraceOmegaDigest(omegaSnapshot)
	if err != nil {
		return nil, err
	}
	key := prfInputTraceStaticKey{params: paramsDigest, omega: omegaDigest}

	entry, err := prfInputTraceStaticCache.GetOrCreate(key, func() (*prfInputTraceStaticEntry, error) {
		entry := new(prfInputTraceStaticEntry)
		ir, buildErr := prf.BuildInputTraceIR(params)
		if buildErr == nil {
			var constraints []prf.InputTraceConstraint
			constraints, buildErr = inputTraceConstraintsWithoutOmittedFinals(ir)
			if buildErr == nil {
				var lagrange [][]uint64
				lagrange, buildErr = buildLagrangeBasisCoeffs(omegaSnapshot, ir.Q)
				if buildErr == nil {
					entry.static = &prfInputTraceStatic{IR: ir, Lagrange: lagrange, Constraints: constraints}
				}
			}
		}
		// Invalid reviewed-parameter combinations are deterministic. Retaining
		// their error avoids repeating the expensive construction while keeping
		// the cache value immutable.
		entry.err = buildErr
		return entry, nil
	})
	if err != nil {
		return nil, err
	}
	return entry.static, entry.err
}

func canonicalPRFInputTraceLayout(startRow, tagCount int) (*prfInputTraceLayout, error) {
	if startRow < 0 || !prf.IsRetainedTagElementCount(tagCount) {
		return nil, fmt.Errorf("invalid canonical PRF input-trace start/tag=%d/%d", startRow, tagCount)
	}
	layout := &prfInputTraceLayout{
		StartRow:       startRow,
		PackWidth:      prfInputTracePackWidth,
		BridgeMatrices: prfInputTraceBridgeMatrices,
		SBoxInputSlots: make([]coeffSlot, prfInputTraceSBoxInputs),
		FinalTagSlots:  make([]coeffSlot, tagCount-len([4]coeffSlot{})),
		FinalTagLanes:  make([]int, tagCount-len([4]coeffSlot{})),
	}
	next := 0
	assign := func() coeffSlot {
		slot := coeffSlot{Row: startRow + next/prfInputTracePackWidth, Coeff: next % prfInputTracePackWidth}
		next++
		return slot
	}
	for i := range layout.SBoxInputSlots {
		layout.SBoxInputSlots[i] = assign()
	}
	for i := range layout.NonceBits {
		layout.NonceBits[i] = assign()
	}
	for i := range layout.FinalTagSlots {
		layout.FinalTagSlots[i] = assign()
		layout.FinalTagLanes[i] = i + len(layout.NonceBits)
	}
	layout.LogicalScalars = next
	layout.PackedRows = (next + layout.PackWidth - 1) / layout.PackWidth
	layout.PaddingScalars = layout.PackedRows*layout.PackWidth - next
	if err := validatePRFInputTraceLayout(layout, tagCount, startRow+layout.PackedRows); err != nil {
		return nil, err
	}
	return layout, nil
}

func clonePRFInputTraceConstraint(src prf.InputTraceConstraint) prf.InputTraceConstraint {
	out := src
	out.Terms = append([]prf.InputTraceTerm(nil), src.Terms...)
	return out
}

func mergePRFInputTraceConstraints(q uint64, label string, a, b prf.InputTraceConstraint) prf.InputTraceConstraint {
	out := prf.InputTraceConstraint{Label: label, Constant: prf.Elem((uint64(a.Constant) + uint64(b.Constant)) % q)}
	type termKey struct {
		Ref   prf.InputTraceRef
		Power uint8
	}
	terms := make(map[termKey]uint64, len(a.Terms)+len(b.Terms))
	for _, source := range [][]prf.InputTraceTerm{a.Terms, b.Terms} {
		for _, term := range source {
			key := termKey{Ref: term.Ref, Power: term.Power}
			terms[key] = (terms[key] + uint64(term.Coeff)) % q
		}
	}
	for key, coeff := range terms {
		if coeff != 0 {
			out.Terms = append(out.Terms, prf.InputTraceTerm{Ref: key.Ref, Power: key.Power, Coeff: prf.Elem(coeff)})
		}
	}
	// Keep construction deterministic without exporting the prf package's
	// internal normalizer.
	for i := 1; i < len(out.Terms); i++ {
		for j := i; j > 0; j-- {
			a, b := out.Terms[j], out.Terms[j-1]
			less := a.Ref.Kind < b.Ref.Kind ||
				(a.Ref.Kind == b.Ref.Kind && (a.Ref.Index < b.Ref.Index ||
					(a.Ref.Index == b.Ref.Index && a.Power < b.Power)))
			if !less {
				break
			}
			out.Terms[j], out.Terms[j-1] = out.Terms[j-1], out.Terms[j]
		}
	}
	return out
}

// inputTraceConstraintsWithoutOmittedFinals substitutes terminal state
// lanes 0..3 out of the paired final-MDS/feed-forward equations.  Adding the
// pair cancels that terminal variable and is algebraically equivalent to the
// existence of its unique value.  Retained lanes keep both equations.
func inputTraceConstraintsWithoutOmittedFinals(ir *prf.InputTraceIR) ([]prf.InputTraceConstraint, error) {
	if ir == nil || ir.TagCount < 4 {
		return nil, fmt.Errorf("invalid PRF input-trace IR")
	}
	finalMDS := make(map[int]prf.InputTraceConstraint, ir.TagCount)
	feedForward := make(map[int]prf.InputTraceConstraint, ir.TagCount)
	core := make([]prf.InputTraceConstraint, 0, len(ir.Constraints))
	for _, constraint := range ir.Constraints {
		var lane int
		switch {
		case strings.HasPrefix(constraint.Label, "final_mds["):
			if _, err := fmt.Sscanf(constraint.Label, "final_mds[%d]", &lane); err != nil {
				return nil, fmt.Errorf("parse %q: %w", constraint.Label, err)
			}
			finalMDS[lane] = clonePRFInputTraceConstraint(constraint)
		case strings.HasPrefix(constraint.Label, "feed_forward_tag["):
			if _, err := fmt.Sscanf(constraint.Label, "feed_forward_tag[%d]", &lane); err != nil {
				return nil, fmt.Errorf("parse %q: %w", constraint.Label, err)
			}
			feedForward[lane] = clonePRFInputTraceConstraint(constraint)
		default:
			core = append(core, clonePRFInputTraceConstraint(constraint))
		}
	}
	if len(finalMDS) != ir.TagCount || len(feedForward) != ir.TagCount {
		return nil, fmt.Errorf("terminal PRF equations=%d/%d want %d/%d", len(finalMDS), len(feedForward), ir.TagCount, ir.TagCount)
	}
	out := make([]prf.InputTraceConstraint, 0, len(core)+4+2*(ir.TagCount-4))
	out = append(out, core...)
	for lane := 0; lane < ir.TagCount; lane++ {
		if lane < 4 {
			out = append(out, mergePRFInputTraceConstraints(ir.Q, fmt.Sprintf("terminal_tag_substituted[%d]", lane), finalMDS[lane], feedForward[lane]))
			continue
		}
		out = append(out, finalMDS[lane], feedForward[lane])
	}
	return out, nil
}

func newPRFInputTraceRelation(
	q uint64,
	params *prf.Params,
	payload *prfInputTraceLayout,
	keySourceSlots []coeffSlot,
	tagPublic []int64,
	omega []uint64,
	witnessRows int,
) (*prfInputTraceRelation, error) {
	if params == nil {
		return nil, fmt.Errorf("nil PRF params")
	}
	if err := params.Validate(); err != nil {
		return nil, fmt.Errorf("PRF params: %w", err)
	}
	if params.Q != q {
		return nil, fmt.Errorf("PRF/ring modulus=%d/%d", params.Q, q)
	}
	if len(omega) != prfInputTracePackWidth {
		return nil, fmt.Errorf("PRF input-trace omega width=%d want %d", len(omega), prfInputTracePackWidth)
	}
	if err := validatePRFInputTraceLayout(payload, params.LenTag, witnessRows); err != nil {
		return nil, err
	}
	if credential.IntGenISISPRFCarrierDigitLen != params.LenKey*credential.IntGenISISPRFCarrierDigitsPerLane {
		return nil, fmt.Errorf("PRF carrier digit shape=%d want lenkey=%d times digits=%d", credential.IntGenISISPRFCarrierDigitLen, params.LenKey, credential.IntGenISISPRFCarrierDigitsPerLane)
	}
	wantKeySources := credential.IntGenISISPRFCarrierDigitLen
	if len(keySourceSlots) != wantKeySources {
		return nil, fmt.Errorf("PRF input-trace carrier digit slots=%d want %d", len(keySourceSlots), wantKeySources)
	}
	seenKeySources := make(map[coeffSlot]struct{}, len(keySourceSlots))
	for i, slot := range keySourceSlots {
		if slot.Row < 0 || slot.Row >= witnessRows || slot.Coeff < 0 || slot.Coeff >= len(omega) {
			return nil, fmt.Errorf("PRF carrier digit source slot %d=%+v outside rows/width=%d/%d", i, slot, witnessRows, len(omega))
		}
		if _, duplicate := seenKeySources[slot]; duplicate {
			return nil, fmt.Errorf("duplicate PRF carrier digit source slot %d=%+v", i, slot)
		}
		seenKeySources[slot] = struct{}{}
	}
	maxPacked := uint64(1)
	for range credential.IntGenISISPRFCarrierDigitsPerLane {
		maxPacked *= uint64(credential.IntGenISISPRFCarrierBase)
	}
	if maxPacked == 0 || maxPacked-1 >= q {
		return nil, fmt.Errorf("PRF carrier lane maximum=%d must be below q=%d", maxPacked-1, q)
	}
	if len(tagPublic) != params.LenTag {
		return nil, fmt.Errorf("public tag lanes=%d want %d", len(tagPublic), params.LenTag)
	}
	tag := make([]uint64, len(tagPublic))
	for i, value := range tagPublic {
		if value < 0 || uint64(value) >= q {
			return nil, fmt.Errorf("public tag lane %d=%d is not canonical modulo %d", i, value, q)
		}
		tag[i] = uint64(value)
	}
	static, err := preparePRFInputTraceStatic(params, omega)
	if err != nil {
		return nil, fmt.Errorf("prepare PRF input-trace relation: %w", err)
	}
	relation := &prfInputTraceRelation{
		Q:               q,
		IR:              static.IR,
		Payload:         clonePRFInputTraceLayout(payload),
		KeySourceSlots:  cloneCoeffSlots(keySourceSlots),
		Tag:             tag,
		Omega:           append([]uint64(nil), omega...),
		Lagrange:        static.Lagrange,
		Constraints:     static.Constraints,
		BooleanBitSlots: payload.NonceBits,
	}
	relation.KPlan, err = newPRFInputTraceKPlan(relation)
	if err != nil {
		return nil, fmt.Errorf("prepare PRF input-trace K plan: %w", err)
	}
	return relation, nil
}

func loadPublicPRFParams(pub publicInputs, tagCount int) (*prf.Params, error) {
	profile, ok := credential.LookupProfile(pub.ProfileBinding.ProfileID)
	if !ok {
		return nil, fmt.Errorf("public profile binding does not resolve to a retained profile")
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil || pub.ProfileBinding.ManifestDigest != manifestDigest {
		return nil, fmt.Errorf("public profile binding does not resolve to a retained profile")
	}
	params, err := loadProfilePRFParams(profile)
	if err != nil {
		return nil, err
	}
	canonical, err := prf.CanonicalParamsBytes(params)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, pub.ProfileBinding.PRFParameters) {
		return nil, fmt.Errorf("public PRF parameter binding does not match its profile")
	}
	if params.LenTag != tagCount {
		return nil, fmt.Errorf("manifest-bound PRF tag width=%d want %d", params.LenTag, tagCount)
	}
	return params, nil
}

func newPRFInputTraceRelationForShowing(
	ringQ *ring.Ring,
	pub publicInputs,
	layout *intGenISISShowingRowLayout,
	omega []uint64,
	params *prf.Params,
	witnessRows int,
) (*prfInputTraceRelation, error) {
	if ringQ == nil || layout == nil || layout.LayoutKind != intGenISISShowingLayout {
		return nil, fmt.Errorf("missing retained showing layout")
	}
	if params == nil {
		var err error
		params, err = loadPublicPRFParams(pub, layout.PRFInputTraceTagCount)
		if err != nil {
			return nil, err
		}
	}
	payload, err := canonicalPRFInputTraceLayout(layout.PRFInputTraceStart, layout.PRFInputTraceTagCount)
	if err != nil {
		return nil, err
	}
	if layout.MSECompressionLevel <= 0 || layout.MSECompressionPackWidth != 2 ||
		layout.MSECompressionAlphabet != credential.IntGenISISPRFCarrierBase ||
		layout.MSECompressionDecodeDegree != 8 ||
		layout.MCompressedSourceRows != int(ringQ.N)/len(omega) {
		return nil, fmt.Errorf("retained PRF key requires the full ternary M carrier layout")
	}
	semantic, err := intGenISISSemanticLayout(int(ringQ.N), pub.BoundB)
	if err != nil {
		return nil, fmt.Errorf("derive retained semantic PRF layout: %w", err)
	}
	keySources, err := intGenISISPRFCarrierSourceSlots(
		semantic, layout.MCarrierStart, layout.MCarrierCount, len(omega), int(ringQ.N),
	)
	if err != nil {
		return nil, fmt.Errorf("retained PRF carrier digit sources: %w", err)
	}
	return newPRFInputTraceRelation(ringQ.Modulus[0], params, payload, keySources, pub.Tag, omega, witnessRows)
}

func powFq(value uint64, power uint8, q uint64) (uint64, error) {
	switch power {
	case 1:
		return value % q, nil
	case 2:
		return modMul(value, value, q), nil
	case 3:
		return modMul(modMul(value, value, q), value, q), nil
	default:
		return 0, fmt.Errorf("unsupported PRF power %d", power)
	}
}

func (relation *prfInputTraceRelation) evalSelectedF(x uint64, rows []uint64, slot coeffSlot, power uint8) (uint64, error) {
	if slot.Row < 0 || slot.Row >= len(rows) || slot.Coeff < 0 || slot.Coeff >= len(relation.Lagrange) {
		return 0, fmt.Errorf("PRF slot %+v outside replay rows/width=%d/%d", slot, len(rows), len(relation.Lagrange))
	}
	powered, err := powFq(rows[slot.Row], power, relation.Q)
	if err != nil {
		return 0, err
	}
	return modMul(evalPoly(relation.Lagrange[slot.Coeff], x, relation.Q), powered, relation.Q), nil
}

func (relation *prfInputTraceRelation) evalRefF(x uint64, rows []uint64, ref prf.InputTraceRef, power uint8) (uint64, error) {
	selector0 := evalPoly(relation.Lagrange[0], x, relation.Q)
	switch ref.Kind {
	case prf.InputTraceRefKey:
		if ref.Index < 0 || ref.Index >= relation.IR.KeyCount || power != 1 {
			return 0, fmt.Errorf("invalid key ref/power=%d/%d", ref.Index, power)
		}
		acc, pow := uint64(0), uint64(1)
		for digit := 0; digit < credential.IntGenISISPRFCarrierDigitsPerLane; digit++ {
			value, err := relation.evalSelectedF(x, rows, relation.KeySourceSlots[ref.Index*credential.IntGenISISPRFCarrierDigitsPerLane+digit], 1)
			if err != nil {
				return 0, err
			}
			acc = modAdd(acc, modMul(pow, value, relation.Q), relation.Q)
			pow = modMul(pow, uint64(credential.IntGenISISPRFCarrierBase), relation.Q)
		}
		return acc, nil
	case prf.InputTraceRefNonce:
		if power != 1 || ref.Index < 0 || ref.Index >= relation.IR.NonceCount {
			return 0, fmt.Errorf("invalid nonce ref/power=%d/%d", ref.Index, power)
		}
		if ref.Index < prf.FixedZeroLaneCount {
			return 0, nil
		}
		if ref.Index != prf.FixedZeroLaneCount {
			return 0, fmt.Errorf("unsupported hidden nonce ref %d", ref.Index)
		}
		acc := uint64(0)
		for bit, slot := range relation.BooleanBitSlots {
			value, err := relation.evalSelectedF(x, rows, slot, 1)
			if err != nil {
				return 0, err
			}
			acc = modAdd(acc, modMul(uint64(1<<bit), value, relation.Q), relation.Q)
		}
		return acc, nil
	case prf.InputTraceRefSBoxInput:
		if ref.Index < 0 || ref.Index >= len(relation.Payload.SBoxInputSlots) {
			return 0, fmt.Errorf("s-box ref %d out of range", ref.Index)
		}
		return relation.evalSelectedF(x, rows, relation.Payload.SBoxInputSlots[ref.Index], power)
	case prf.InputTraceRefFinalTagState:
		if ref.Index < 4 || ref.Index >= relation.IR.TagCount || power != 1 {
			return 0, fmt.Errorf("invalid retained terminal ref/power=%d/%d", ref.Index, power)
		}
		return relation.evalSelectedF(x, rows, relation.Payload.FinalTagSlots[ref.Index-4], 1)
	case prf.InputTraceRefPublicTag:
		if ref.Index < 0 || ref.Index >= len(relation.Tag) || power != 1 {
			return 0, fmt.Errorf("invalid public tag ref/power=%d/%d", ref.Index, power)
		}
		return modMul(selector0, relation.Tag[ref.Index], relation.Q), nil
	default:
		return 0, fmt.Errorf("unsupported PRF ref kind %d", ref.Kind)
	}
}

func (relation *prfInputTraceRelation) Evaluator(domainPoints []uint64) constraintEvaluator {
	if relation == nil {
		return nil
	}
	points := append([]uint64(nil), domainPoints...)
	return func(evalIdx uint64, rows []uint64) ([]uint64, []uint64, error) {
		idx := int(evalIdx)
		if idx < 0 || idx >= len(points) {
			return nil, nil, fmt.Errorf("PRF input-trace eval index %d outside domain=%d", idx, len(points))
		}
		x := points[idx] % relation.Q
		fagg := make([]uint64, 0, len(relation.BooleanBitSlots)+len(relation.Constraints))
		for _, slot := range relation.BooleanBitSlots {
			square, err := relation.evalSelectedF(x, rows, slot, 2)
			if err != nil {
				return nil, nil, err
			}
			linear, err := relation.evalSelectedF(x, rows, slot, 1)
			if err != nil {
				return nil, nil, err
			}
			fagg = append(fagg, modSub(square, linear, relation.Q))
		}
		selector0 := evalPoly(relation.Lagrange[0], x, relation.Q)
		for _, constraint := range relation.Constraints {
			acc := modMul(selector0, uint64(constraint.Constant), relation.Q)
			for _, term := range constraint.Terms {
				value, err := relation.evalRefF(x, rows, term.Ref, term.Power)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", constraint.Label, err)
				}
				acc = modAdd(acc, modMul(uint64(term.Coeff), value, relation.Q), relation.Q)
			}
			fagg = append(fagg, acc)
		}
		return nil, fagg, nil
	}
}

func powK(K *kf.Field, value kf.Elem, power uint8) (kf.Elem, error) {
	switch power {
	case 1:
		return value, nil
	case 2:
		var square kf.Elem
		K.SquareInto(&square, value)
		return square, nil
	case 3:
		var square, cube kf.Elem
		K.SquareInto(&square, value)
		K.MulInto(&cube, square, value)
		return cube, nil
	default:
		return kf.Elem{}, fmt.Errorf("unsupported PRF K power %d", power)
	}
}

// scaleKElemByFq and addScaledKElemByFq exploit that relation
// coefficients live in F_q. Calling K.Mul(K.EmbedF(c), value) allocates a
// schoolbook extension-field product even though multiplication by c is
// coordinate-wise; semantic-Q evaluates this relation hundreds of times, so
// keeping the base-field operation explicit is material to the proving-time
// gate.
func scaleKElemByFq(K *kf.Field, value kf.Elem, scalar uint64) kf.Elem {
	out := K.Zero()
	scalar %= K.Q
	for i := 0; i < K.Theta && i < len(value.Limb); i++ {
		out.Limb[i] = modMul(value.Limb[i]%K.Q, scalar, K.Q)
	}
	return out
}

func addScaledKElemByFq(K *kf.Field, dst *kf.Elem, value kf.Elem, scalar uint64) {
	if dst == nil {
		return
	}
	if len(dst.Limb) != K.Theta {
		dst.Limb = make([]uint64, K.Theta)
	}
	scalar %= K.Q
	if scalar == 0 {
		return
	}
	for i := 0; i < K.Theta && i < len(value.Limb); i++ {
		dst.Limb[i] = modAdd(dst.Limb[i], modMul(value.Limb[i]%K.Q, scalar, K.Q), K.Q)
	}
}

func embeddedFqValue(K *kf.Field, value kf.Elem) (uint64, bool) {
	if K == nil || len(value.Limb) != K.Theta {
		return 0, false
	}
	for i := 1; i < len(value.Limb); i++ {
		if value.Limb[i]%K.Q != 0 {
			return 0, false
		}
	}
	return value.Limb[0] % K.Q, true
}

func (relation *prfInputTraceRelation) KEvaluator(K *kf.Field) (kConstraintEvaluator, error) {
	if relation == nil || K == nil || K.Q != relation.Q {
		return nil, fmt.Errorf("nil/mismatched PRF input-trace K relation")
	}
	return func(e kf.Elem, rows []kf.Elem) ([]kf.Elem, []kf.Elem, error) {
		basePoint, embeddedPoint := embeddedFqValue(K, e)
		lagrangeValues := make([]kf.Elem, len(relation.Lagrange))
		for i := range relation.Lagrange {
			if embeddedPoint {
				lagrangeValues[i] = K.EmbedF(evalPoly(relation.Lagrange[i], basePoint, relation.Q))
			} else {
				lagrangeValues[i] = K.EvalFPolyAtK(relation.Lagrange[i], e)
			}
		}
		type selectedKey struct {
			slot  coeffSlot
			power uint8
		}
		selectedCache := make(map[selectedKey]kf.Elem, len(relation.Payload.SBoxInputSlots)*2+64)
		selected := func(slot coeffSlot, power uint8) (kf.Elem, error) {
			key := selectedKey{slot: slot, power: power}
			if value, ok := selectedCache[key]; ok {
				return value, nil
			}
			if slot.Row < 0 || slot.Row >= len(rows) || slot.Coeff < 0 || slot.Coeff >= len(lagrangeValues) {
				return kf.Elem{}, fmt.Errorf("PRF K slot %+v outside replay rows/width=%d/%d", slot, len(rows), len(lagrangeValues))
			}
			powered, err := powK(K, rows[slot.Row], power)
			if err != nil {
				return kf.Elem{}, err
			}
			var value kf.Elem
			if embeddedPoint {
				value = scaleKElemByFq(K, powered, lagrangeValues[slot.Coeff].Limb[0])
			} else {
				value = K.Mul(lagrangeValues[slot.Coeff], powered)
			}
			selectedCache[key] = value
			return value, nil
		}

		type refKey struct {
			ref   prf.InputTraceRef
			power uint8
		}
		refCache := make(map[refKey]kf.Elem, relation.IR.SBoxCount*2+relation.IR.KeyCount+relation.IR.NonceCount+2*relation.IR.TagCount)
		resolve := func(ref prf.InputTraceRef, power uint8) (kf.Elem, error) {
			key := refKey{ref: ref, power: power}
			if value, ok := refCache[key]; ok {
				return value, nil
			}
			value := K.Zero()
			switch ref.Kind {
			case prf.InputTraceRefKey:
				if ref.Index < 0 || ref.Index >= relation.IR.KeyCount || power != 1 {
					return kf.Elem{}, fmt.Errorf("invalid K key ref/power=%d/%d", ref.Index, power)
				}
				pow := uint64(1)
				for digit := 0; digit < credential.IntGenISISPRFCarrierDigitsPerLane; digit++ {
					source, err := selected(relation.KeySourceSlots[ref.Index*credential.IntGenISISPRFCarrierDigitsPerLane+digit], 1)
					if err != nil {
						return kf.Elem{}, err
					}
					addScaledKElemByFq(K, &value, source, pow)
					pow = modMul(pow, uint64(credential.IntGenISISPRFCarrierBase), relation.Q)
				}
			case prf.InputTraceRefNonce:
				if power != 1 || ref.Index < 0 || ref.Index >= relation.IR.NonceCount {
					return kf.Elem{}, fmt.Errorf("invalid K nonce ref/power=%d/%d", ref.Index, power)
				}
				if ref.Index < prf.FixedZeroLaneCount {
					break
				}
				if ref.Index != prf.FixedZeroLaneCount {
					return kf.Elem{}, fmt.Errorf("unsupported hidden K nonce ref %d", ref.Index)
				}
				for bit, slot := range relation.BooleanBitSlots {
					bitValue, err := selected(slot, 1)
					if err != nil {
						return kf.Elem{}, err
					}
					addScaledKElemByFq(K, &value, bitValue, uint64(1<<bit))
				}
			case prf.InputTraceRefSBoxInput:
				if ref.Index < 0 || ref.Index >= len(relation.Payload.SBoxInputSlots) {
					return kf.Elem{}, fmt.Errorf("k s-box ref %d out of range", ref.Index)
				}
				var err error
				value, err = selected(relation.Payload.SBoxInputSlots[ref.Index], power)
				if err != nil {
					return kf.Elem{}, err
				}
			case prf.InputTraceRefFinalTagState:
				if ref.Index < 4 || ref.Index >= relation.IR.TagCount || power != 1 {
					return kf.Elem{}, fmt.Errorf("invalid K retained terminal ref/power=%d/%d", ref.Index, power)
				}
				var err error
				value, err = selected(relation.Payload.FinalTagSlots[ref.Index-4], 1)
				if err != nil {
					return kf.Elem{}, err
				}
			case prf.InputTraceRefPublicTag:
				if ref.Index < 0 || ref.Index >= len(relation.Tag) || power != 1 {
					return kf.Elem{}, fmt.Errorf("invalid K public tag ref/power=%d/%d", ref.Index, power)
				}
				value = scaleKElemByFq(K, lagrangeValues[0], relation.Tag[ref.Index])
			default:
				return kf.Elem{}, fmt.Errorf("unsupported PRF K ref kind %d", ref.Kind)
			}
			refCache[key] = value
			return value, nil
		}

		fagg := make([]kf.Elem, 0, len(relation.BooleanBitSlots)+len(relation.Constraints))
		for _, slot := range relation.BooleanBitSlots {
			square, err := selected(slot, 2)
			if err != nil {
				return nil, nil, err
			}
			linear, err := selected(slot, 1)
			if err != nil {
				return nil, nil, err
			}
			fagg = append(fagg, K.Sub(square, linear))
		}
		for _, constraint := range relation.Constraints {
			acc := scaleKElemByFq(K, lagrangeValues[0], uint64(constraint.Constant))
			for _, term := range constraint.Terms {
				value, err := resolve(term.Ref, term.Power)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", constraint.Label, err)
				}
				addScaledKElemByFq(K, &acc, value, uint64(term.Coeff))
			}
			fagg = append(fagg, acc)
		}
		return nil, fagg, nil
	}, nil
}

// prfInputTraceKSelectedPlan identifies one selector-weighted witness value
// shared by one or more PRF constraints. The evaluator compiles these common
// subexpressions once and addresses them by dense integer index.
