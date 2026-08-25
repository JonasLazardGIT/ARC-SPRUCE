package piop

import (
	"reflect"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestBoundSpecConstructorsRejectInvalidParameters(t *testing.T) {
	const encoding = string(credential.IntGenISISShortnessEncoding5)
	const bound = uint64(credential.IntGenISISNTRUBeta)
	const q = uint64(credential.IntGenISISSharedModulusQ)
	if _, err := newShiftedMixedRadixLinfSpec(100, encoding, 1, bound); err == nil {
		t.Fatal("even modulus accepted")
	}
	if _, err := newShiftedMixedRadixLinfSpec(q, encoding, 1, bound-1); err == nil {
		t.Fatal("guard/product accepted a smaller interval")
	}
	if _, err := newShiftedMixedRadixLinfSpec(q, encoding, 1, bound+1); err == nil {
		t.Fatal("guard/product accepted a larger interval")
	}
	if _, err := newShiftedMixedRadixLinfSpec(12283, encoding, 1, bound); err == nil {
		t.Fatal("non-canonical interval modulo q accepted")
	}
	if _, err := newShiftedMixedRadixLinfSpec(q, "", 1, bound); err == nil {
		t.Fatal("missing encoding identity accepted")
	}
	if _, err := newShiftedMixedRadixLinfSpec(q, encoding, 0, bound); err == nil {
		t.Fatal("zero blinding count accepted")
	}
	desc, err := closedShiftedMixedRadixDescriptor(encoding)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() shiftedMixedRadixDescriptor {
		out := desc
		out.Radices = append([]uint64(nil), desc.Radices...)
		guard := *desc.Guard
		out.Guard = &guard
		return out
	}
	malformed := []struct {
		name   string
		mutate func(*shiftedMixedRadixDescriptor)
	}{
		{name: "empty-radices", mutate: func(d *shiftedMixedRadixDescriptor) { d.Radices = nil }},
		{name: "radix-product", mutate: func(d *shiftedMixedRadixDescriptor) { d.Radices[0]++ }},
		{name: "missing-guard", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard = nil }},
		{name: "guard-id", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.GuardID = "substituted" }},
		{name: "left-index", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Left.DigitIndex-- }},
		{name: "left-kind", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Left.Kind = "substituted" }},
		{name: "left-parameter", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Left.Parameter-- }},
		{name: "right-index", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Right.DigitIndex-- }},
		{name: "right-kind", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Right.Kind = "substituted" }},
		{name: "right-parameter", mutate: func(d *shiftedMixedRadixDescriptor) { d.Guard.Right.Parameter++ }},
	}
	for _, test := range malformed {
		t.Run(test.name, func(t *testing.T) {
			bad := clone()
			test.mutate(&bad)
			if _, err := newShiftedMixedRadixLinfSpecFromDescriptor(q, bad, 1, bound); err == nil {
				t.Fatal("malformed closed descriptor accepted")
			}
		})
	}
	if _, err := newRangeMembershipSpec(0, 1); err == nil {
		t.Fatal("zero modulus accepted")
	}
	if _, err := newRangeMembershipSpec(101, -1); err == nil {
		t.Fatal("negative range accepted")
	}
	if _, err := newRangeMembershipSpec(101, 51); err == nil {
		t.Fatal("range with repeated field roots accepted")
	}
}

func TestRangeMembershipSpecCoefficients(t *testing.T) {
	spec, err := newRangeMembershipSpec(101, 1)
	if err != nil {
		t.Fatal(err)
	}
	// (X+1)X(X-1) = X^3-X over F_101.
	want := []uint64{0, 100, 0, 1}
	if !reflect.DeepEqual(spec.Coeffs, want) {
		t.Fatalf("coefficients=%v want %v", spec.Coeffs, want)
	}
}
