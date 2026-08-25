package piop

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"reflect"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func TestCanonicalRowLayoutBindingPreservesRetainedEncoding(t *testing.T) {
	layout := rowLayout{
		RingDegree:         1024,
		SigCount:           91,
		IntGenISISPreSign:  &intGenISISPreSignRowLayout{LayoutKind: "issuance", MStart: -1, MCount: 1},
		IntGenISISShowing:  &intGenISISShowingRowLayout{LayoutKind: "showing", UStart: -1, UCount: 2},
		HasExplicitBaseIdx: true,
		X0Len:              3,
	}

	got, err := canonicalRowLayoutBytes(layout)
	if err != nil {
		t.Fatalf("canonical row-layout binding: %v", err)
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticRelationLayout)
	if err != nil {
		t.Fatalf("semantic layout frame: %v", err)
	}
	// Spell out the canonical DTO so runtime refactoring cannot silently move or
	// repurpose transcript-bound slots.
	wantBinding := canonicalRowLayoutBinding{
		RingDegree:         layout.RingDegree,
		SigCount:           layout.SigCount,
		IntGenISISPreSign:  layout.IntGenISISPreSign,
		IntGenISISShowing:  layout.IntGenISISShowing,
		HasExplicitBaseIdx: layout.HasExplicitBaseIdx,
		X0Len:              layout.X0Len,
	}
	want, err := appendCanonicalLayoutStructValue(appendLengthPrefixed(nil, frame), reflect.ValueOf(wantBinding), "RowLayout")
	if err != nil {
		t.Fatalf("retained canonical row-layout encoding: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical rowLayout DTO changed transcript bytes: got %d bytes, want %d", len(got), len(want))
	}
	const frozenDigest = "d36462030d5a4c3d963f5148a2cbc2ffe774d1ed3b63a7680a59cbdb7b552177"
	if digest := sha256.Sum256(got); hex.EncodeToString(digest[:]) != frozenDigest {
		t.Fatalf("canonical row-layout fixture digest=%x want %s", digest, frozenDigest)
	}
}

func TestCanonicalPublicInputBindingExcludesNonceAndContextData(t *testing.T) {
	runtimeInput := publicInputs{
		Tag:            []int64{1, 2},
		BoundB:         6,
		X0Len:          7,
		SignatureBound: 8,
		HashInputBound: 9,
		RingDegree:     1024,
		HashRelation:   "relation",
		IntGenISIS:     true,
	}
	want := canonicalPublicInputBinding{
		Tag:            runtimeInput.Tag,
		BoundB:         runtimeInput.BoundB,
		X0Len:          runtimeInput.X0Len,
		SignatureBound: runtimeInput.SignatureBound,
		HashInputBound: runtimeInput.HashInputBound,
		RingDegree:     runtimeInput.RingDegree,
		HashRelation:   runtimeInput.HashRelation,
		IntGenISIS:     runtimeInput.IntGenISIS,
	}
	if got := canonicalPublicInputBindingFor(runtimeInput); !reflect.DeepEqual(got, want) {
		t.Fatalf("canonical public binding changed: got %#v want %#v", got, want)
	}

	typeOf := reflect.TypeOf(canonicalPublicInputBinding{})
	wantFields := []string{
		"Com", "RI0", "RI1", "Ac", "CM", "AS", "A", "B", "T", "Tag",
		"BoundB", "X0Len", "X0CoeffBound",
		"SignatureBound", "HashInputBound", "TargetDim", "TargetHidingLambda",
		"RingDegree", "HashRelation", "IntGenISIS", "ProfileBinding",
	}
	if typeOf.NumField() != len(wantFields) {
		t.Fatalf("canonical public binding fields=%d want=%d", typeOf.NumField(), len(wantFields))
	}
	for i, wantName := range wantFields {
		if gotName := typeOf.Field(i).Name; gotName != wantName {
			t.Fatalf("canonical public binding field %d=%q want=%q", i, gotName, wantName)
		}
	}
	encoded, err := canonicalPublicInputsBytes(runtimeInput)
	if err != nil {
		t.Fatalf("canonical public input: %v", err)
	}
	if bytes.Contains(encoded, []byte("Context")) || bytes.Contains(encoded, []byte("Nonce")) {
		t.Fatal("public statement encodes context or private nonce data")
	}
}

func TestCanonicalPublicPolyBytesCoefficientBounds(t *testing.T) {
	const ringDegree = 1024
	q := uint64(credential.IntGenISISSharedModulusQ)
	tests := []struct {
		name    string
		value   uint64
		index   int
		wantErr bool
	}{
		{name: "zero", value: 0, index: 0},
		{name: "largest canonical", value: q - 1, index: ringDegree - 1},
		{name: "modulus", value: q, index: 0, wantErr: true},
		{name: "modulus plus one", value: q + 1, index: ringDegree / 2, wantErr: true},
		{name: "twice modulus minus one", value: 2*q - 1, index: ringDegree - 1, wantErr: true},
		{name: "maximum uint64", value: math.MaxUint64, index: ringDegree / 3, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			poly := ring.NewPoly(ringDegree, 0)
			poly.Coeffs[0][test.index] = test.value
			encoded, err := canonicalPublicPolyBytes(poly, ringDegree, q)
			if test.wantErr {
				if err == nil {
					t.Fatalf("coefficient %d=%d was accepted; encoded bytes=%d", test.index, test.value, len(encoded))
				}
				if !strings.Contains(err.Error(), ">=q") {
					t.Fatalf("coefficient %d=%d error=%q, want canonical-bound rejection", test.index, test.value, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("canonical coefficient %d=%d rejected: %v", test.index, test.value, err)
			}
			if len(encoded) != 16+8*ringDegree {
				t.Fatalf("encoded bytes=%d want=%d", len(encoded), 16+8*ringDegree)
			}
		})
	}
}
