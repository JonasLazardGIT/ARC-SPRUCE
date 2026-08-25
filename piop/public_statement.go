package piop

import (
	"encoding/binary"
	"fmt"
	"reflect"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// canonicalPublicInputBinding is the closed transcript-facing shape of the
// retained public statement. It preserves every protocol-bound field name,
// type, order, and zero value independently of the smaller runtime input
// types used by the issuance and showing pipelines.
type canonicalPublicInputBinding struct {
	Com                []*ring.Poly
	RI0                []*ring.Poly
	RI1                []*ring.Poly
	Ac                 [][]*ring.Poly
	CM                 [][]*ring.Poly
	AS                 [][]*ring.Poly
	A                  [][]*ring.Poly
	B                  []*ring.Poly
	T                  []int64
	Tag                []int64
	BoundB             int64
	X0Len              int
	X0CoeffBound       int64
	SignatureBound     int64
	HashInputBound     int64
	TargetDim          int
	TargetHidingLambda int
	RingDegree         int
	HashRelation       string
	IntGenISIS         bool
	ProfileBinding     credential.ProfileTranscriptBinding
}

func canonicalPublicInputBindingFor(pub publicInputs) canonicalPublicInputBinding {
	return canonicalPublicInputBinding{
		Com: pub.Com, CM: pub.CM, AS: pub.AS, A: pub.A, B: pub.B,
		Tag:    pub.Tag,
		BoundB: pub.BoundB, X0Len: pub.X0Len,
		SignatureBound: pub.SignatureBound, HashInputBound: pub.HashInputBound,
		RingDegree: pub.RingDegree, HashRelation: pub.HashRelation,
		IntGenISIS: pub.IntGenISIS, ProfileBinding: pub.ProfileBinding,
	}
}

// canonicalPublicInputsBytes is the lossless, injectively framed encoding of
// every field bound by the retained Fiat--Shamir transcript. It preserves the
// fixed field order and canonical zero values for both phases.
func canonicalPublicInputsBytes(pub publicInputs) ([]byte, error) {
	binding := canonicalPublicInputBindingFor(pub)
	if binding.RingDegree != 1024 {
		return nil, fmt.Errorf("canonical retained public ring degree=%d want target degree 1024", binding.RingDegree)
	}
	out := make([]byte, 0, 4096)
	appendFrame := func(name string, payload []byte) {
		out = appendLengthPrefixed(out, []byte(name))
		out = appendLengthPrefixed(out, payload)
	}
	statementFrame, err := protocolid.SemanticFrame(protocolid.SemanticPublicStatement)
	if err != nil {
		return nil, fmt.Errorf("frame canonical public statement: %w", err)
	}
	appendFrame("encoding", statementFrame)

	err = nil
	appendPolyVector := func(name string, polys []*ring.Poly) {
		if err != nil {
			return
		}
		var payload []byte
		payload = appendUint64(payload, uint64(len(polys)))
		for i, poly := range polys {
			var encoded []byte
			encoded, err = canonicalPublicPolyBytes(poly, binding.RingDegree, credential.IntGenISISSharedModulusQ)
			if err != nil {
				err = fmt.Errorf("canonical retained public %s[%d]: %w", name, i, err)
				return
			}
			payload = appendLengthPrefixed(payload, encoded)
		}
		appendFrame(name, payload)
	}
	appendPolyMatrix := func(name string, matrix [][]*ring.Poly) {
		if err != nil {
			return
		}
		var payload []byte
		payload = appendUint64(payload, uint64(len(matrix)))
		for i, row := range matrix {
			rowPayload := appendUint64(nil, uint64(len(row)))
			for j, poly := range row {
				var encoded []byte
				encoded, err = canonicalPublicPolyBytes(poly, binding.RingDegree, credential.IntGenISISSharedModulusQ)
				if err != nil {
					err = fmt.Errorf("canonical retained public %s[%d][%d]: %w", name, i, j, err)
					return
				}
				rowPayload = appendLengthPrefixed(rowPayload, encoded)
			}
			payload = appendLengthPrefixed(payload, rowPayload)
		}
		appendFrame(name, payload)
	}
	appendInt64Vector := func(name string, values []int64) {
		payload := appendUint64(nil, uint64(len(values)))
		for _, value := range values {
			payload = appendUint64(payload, uint64(value))
		}
		appendFrame(name, payload)
	}
	appendBytes := func(name string, value []byte) {
		appendFrame(name, append([]byte(nil), value...))
	}
	appendInt64 := func(name string, value int64) {
		appendFrame(name, appendUint64(nil, uint64(value)))
	}
	appendInt := func(name string, value int) {
		appendFrame(name, appendUint64(nil, uint64(int64(value))))
	}
	appendBool := func(name string, value bool) {
		b := byte(0)
		if value {
			b = 1
		}
		appendFrame(name, []byte{b})
	}

	appendPolyVector("Com", binding.Com)
	appendPolyVector("RI0", binding.RI0)
	appendPolyVector("RI1", binding.RI1)
	appendPolyMatrix("Ac", binding.Ac)
	appendPolyMatrix("CM", binding.CM)
	appendPolyMatrix("AS", binding.AS)
	appendPolyMatrix("A", binding.A)
	appendPolyVector("B", binding.B)
	appendInt64Vector("T", binding.T)
	appendInt64Vector("Tag", binding.Tag)
	appendInt64("BoundB", binding.BoundB)
	appendInt("X0Len", binding.X0Len)
	appendInt64("X0CoeffBound", binding.X0CoeffBound)
	appendInt64("SignatureBound", binding.SignatureBound)
	appendInt64("HashInputBound", binding.HashInputBound)
	appendInt("TargetDim", binding.TargetDim)
	appendInt("TargetHidingLambda", binding.TargetHidingLambda)
	appendInt("RingDegree", binding.RingDegree)
	appendBytes("HashRelation", []byte(binding.HashRelation))
	appendBool("IntGenISIS", binding.IntGenISIS)
	if err != nil {
		return nil, err
	}

	appendFrame("ProfileBinding", canonicalProfileTranscriptBindingBytes(binding.ProfileBinding))
	if len(out) > canonicalProofMaxBytes {
		return nil, fmt.Errorf("canonical retained public statement size %d exceeds limit", len(out))
	}
	return out, nil
}

func canonicalProfileTranscriptBindingBytes(binding credential.ProfileTranscriptBinding) []byte {
	var out []byte
	appendText := func(value string) { out = appendLengthPrefixed(out, []byte(value)) }
	appendText(string(binding.ProfileID))
	appendText(binding.PrimitiveProfileID)
	appendText(binding.PRFProfile)
	appendText(binding.TranscriptMode)
	appendText(binding.TranscriptSuite)
	appendText(binding.ManifestDigest)
	appendText(binding.RelationID)
	appendText(binding.LayoutID)
	appendText(binding.FieldProfileID)
	appendText(binding.FieldProfileDigest)
	out = appendLengthPrefixed(out, binding.FieldProfile)
	out = appendLengthPrefixed(out, binding.PRFParameters)
	out = appendLengthPrefixed(out, binding.ProfileManifest)
	policy := binding.RateLimitPolicy
	appendText(policy.Mode)
	out = appendUint64(out, uint64(policy.FixedZeroLanes))
	out = appendUint64(out, uint64(policy.NonceLanes))
	out = appendUint64(out, uint64(policy.NonceSpaceSize))
	out = appendUint64(out, uint64(policy.NonceBits))
	appendText(policy.HolderUsageMode)
	appendText(policy.VerifierStateMode)
	return out
}

func canonicalPublicPolyBytes(poly *ring.Poly, ringDegree int, q uint64) ([]byte, error) {
	if poly == nil || len(poly.Coeffs) != 1 || len(poly.Coeffs[0]) != ringDegree {
		return nil, fmt.Errorf("polynomial has noncanonical one-limb N=%d shape", ringDegree)
	}
	out := appendUint64(nil, 1)
	out = appendUint64(out, uint64(ringDegree))
	for i, coefficient := range poly.Coeffs[0] {
		if coefficient >= q {
			return nil, fmt.Errorf("coefficient %d=%d is >=q", i, coefficient)
		}
		out = appendUint64(out, coefficient)
	}
	return out, nil
}

func appendLengthPrefixed(dst, value []byte) []byte {
	dst = appendUint64(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendUint64(dst []byte, value uint64) []byte {
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], value)
	return append(dst, word[:]...)
}

// canonicalPublicStatementWithLayoutBytes binds the complete trusted public
// statement and the complete verifier-reconstructed row layout into the retained
// Fiat--Shamir statement.  The layout is not supplied by the proof wire.  This
// prevents distinct internal row inventories from sharing a transcript.
func canonicalPublicStatementWithLayoutBytes(pub publicInputs, layout rowLayout) ([]byte, error) {
	publicBytes, err := canonicalPublicInputsBytes(pub)
	if err != nil {
		return nil, err
	}
	layoutBytes, err := canonicalRowLayoutBytes(layout)
	if err != nil {
		return nil, err
	}
	statementFrame, err := protocolid.SemanticFrame(protocolid.SemanticPublicLayout)
	if err != nil {
		return nil, fmt.Errorf("frame canonical public/layout statement: %w", err)
	}
	codecProfile, err := canonicalProofCodecProfileBytes()
	if err != nil {
		return nil, err
	}
	out := appendLengthPrefixed(nil, statementFrame)
	// Bind the complete codec profile so distinct proof representations cannot
	// share the same Fiat--Shamir statement.
	out = appendLengthPrefixed(out, codecProfile)
	out = appendLengthPrefixed(out, publicBytes)
	out = appendLengthPrefixed(out, layoutBytes)
	if len(out) > canonicalProofMaxBytes {
		return nil, fmt.Errorf("canonical retained public/layout statement size %d exceeds limit", len(out))
	}
	return out, nil
}

func canonicalRowLayoutBytes(layout rowLayout) ([]byte, error) {
	frame, err := protocolid.SemanticFrame(protocolid.SemanticRelationLayout)
	if err != nil {
		return nil, fmt.Errorf("frame canonical relation layout: %w", err)
	}
	out := appendLengthPrefixed(nil, frame)
	return appendCanonicalLayoutStructValue(out, reflect.ValueOf(rowLayoutBinding(layout)), "RowLayout")
}

// appendCanonicalLayoutValue is an injective, field-name-framed encoder for
// the closed rowLayout type graph.  It intentionally includes zero values,
// nil/present markers, and every exported struct field; JSON omitempty tags do
// not participate in this security-critical binding.
func appendCanonicalLayoutValue(dst []byte, value reflect.Value) ([]byte, error) {
	if !value.IsValid() {
		return append(dst, 0), nil
	}
	switch value.Kind() {
	case reflect.Pointer:
		dst = append(dst, 'p')
		if value.IsNil() {
			return append(dst, 0), nil
		}
		dst = append(dst, 1)
		return appendCanonicalLayoutValue(dst, value.Elem())
	case reflect.Struct:
		return appendCanonicalLayoutStructValue(dst, value, canonicalLayoutTypeName(value.Type().Name()))
	case reflect.Slice:
		dst = append(dst, 'l')
		if value.IsNil() {
			return append(dst, 0), nil
		}
		dst = append(dst, 1)
		dst = appendUint64(dst, uint64(value.Len()))
		for i := 0; i < value.Len(); i++ {
			var err error
			dst, err = appendCanonicalLayoutValue(dst, value.Index(i))
			if err != nil {
				return nil, err
			}
		}
		return dst, nil
	case reflect.Array:
		dst = append(dst, 'a')
		dst = appendUint64(dst, uint64(value.Len()))
		for i := 0; i < value.Len(); i++ {
			var err error
			dst, err = appendCanonicalLayoutValue(dst, value.Index(i))
			if err != nil {
				return nil, err
			}
		}
		return dst, nil
	case reflect.String:
		return appendLengthPrefixed(append(dst, 't'), []byte(value.String())), nil
	case reflect.Bool:
		if value.Bool() {
			return append(dst, 'b', 1), nil
		}
		return append(dst, 'b', 0), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return appendUint64(append(dst, 'i'), uint64(value.Int())), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return appendUint64(append(dst, 'u'), value.Uint()), nil
	default:
		return nil, fmt.Errorf("canonical retained row layout contains unsupported %s value", value.Kind())
	}
}

// canonicalLayoutTypeName preserves the transcript labels that predate the
// runtime type cleanup. Go identifier visibility is not protocol material.
func canonicalLayoutTypeName(runtimeName string) string {
	switch runtimeName {
	case "intGenISISPreSignRowLayout":
		return "IntGenISISPreSignRowLayout"
	case "intGenISISShowingRowLayout":
		return "IntGenISISShowingRowLayout"
	default:
		return runtimeName
	}
}

func appendCanonicalLayoutStructValue(dst []byte, value reflect.Value, canonicalName string) ([]byte, error) {
	if value.Kind() != reflect.Struct {
		return nil, fmt.Errorf("canonical layout binding %q is %s, want struct", canonicalName, value.Kind())
	}
	dst = append(dst, 's')
	dst = appendLengthPrefixed(dst, []byte(canonicalName))
	typ := value.Type()
	exported := 0
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).PkgPath == "" {
			exported++
		}
	}
	dst = appendUint64(dst, uint64(exported))
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.PkgPath != "" {
			continue
		}
		dst = appendLengthPrefixed(dst, []byte(field.Name))
		var err error
		dst, err = appendCanonicalLayoutValue(dst, value.Field(i))
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}
