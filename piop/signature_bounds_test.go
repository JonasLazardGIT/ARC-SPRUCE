package piop

import (
	"reflect"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func TestAdoptedSignatureShortnessShapesRepresentRetainedBound(t *testing.T) {
	const q = uint64(credential.IntGenISISSharedModulusQ)
	const bound = int64(credential.IntGenISISNTRUBeta)
	tests := []struct {
		encoding    credential.SigShortnessEncoding
		radices     []uint64
		weights     []uint64
		guardID     string
		guardDegree int
		maxDegree   int
	}{
		{
			encoding: credential.IntGenISISShortnessEncoding5,
			radices:  []uint64{5, 7, 9, 9, 5}, weights: []uint64{1, 5, 35, 315, 2835},
			guardID: "tail-binomial-d4-choose4-times-d3-choose3", guardDegree: 7, maxDegree: 9,
		},
	}
	for _, test := range tests {
		t.Run(string(test.encoding), func(t *testing.T) {
			opts := proofConfig{SigShortnessEncoding: test.encoding}
			spec, err := intGenISISUShortnessSpecForOpts(q, bound, opts)
			if err != nil {
				t.Fatalf("shortness spec: %v", err)
			}
			if spec.EncodingID != string(test.encoding) || spec.ExactBound != uint64(bound) || spec.Offset != bound {
				t.Fatalf("identity/bound=%q/%d/%d", spec.EncodingID, spec.ExactBound, spec.Offset)
			}
			if !reflect.DeepEqual(spec.Radices, test.radices) || !reflect.DeepEqual(spec.Weights, test.weights) {
				t.Fatalf("radices/weights=%v/%v want %v/%v", spec.Radices, spec.Weights, test.radices, test.weights)
			}
			if spec.Guard == nil || spec.Guard.GuardID != test.guardID || spec.Guard.Degree != test.guardDegree {
				t.Fatalf("guard=%+v want id=%q degree=%d", spec.Guard, test.guardID, test.guardDegree)
			}
			degree := signatureShortnessMaxDegree(spec)
			if degree != test.maxDegree {
				t.Fatalf("degree=%d want %d", degree, test.maxDegree)
			}
			if got := intGenISISShortnessConstraintsPerGroup(spec, true); got != spec.L+1 {
				t.Fatalf("digit-only constraints/group=%d want %d", got, spec.L+1)
			}
			if got := intGenISISShortnessConstraintsPerGroup(spec, false); got != spec.L+2 {
				t.Fatalf("reconstructing constraints/group=%d want %d", got, spec.L+2)
			}
			seen := make(map[int64]struct{}, 2*bound+1)
			enumerateMixedRadixTuples(test.radices, func(digits []int64) {
				value := recomposeLinfDigits(digits, spec)
				unsigned := make([]uint64, len(digits))
				for i := range digits {
					unsigned[i] = uint64(digits[i])
				}
				guard, err := evaluateLinfTailGuardF(spec, unsigned)
				if err != nil {
					t.Fatalf("guard %v: %v", digits, err)
				}
				if guard == 0 {
					if value < -bound || value > bound {
						t.Fatalf("accepted tuple %v reconstructs outside interval: %d", digits, value)
					}
					if _, duplicate := seen[value]; duplicate {
						t.Fatalf("duplicate accepted reconstruction %d", value)
					}
					seen[value] = struct{}{}
				} else if value >= -bound && value <= bound {
					t.Fatalf("guard rejected in-range tuple %v reconstructing %d", digits, value)
				}
			})
			if len(seen) != int(2*bound+1) {
				t.Fatalf("unique reconstructions=%d want %d", len(seen), 2*bound+1)
			}
			for value := -bound; value <= bound; value++ {
				digitValues, err := decomposeLinfDigitsShifted(value, spec)
				if err != nil {
					t.Fatalf("decompose %d: %v", value, err)
				}
				if got := recomposeLinfDigits(digitValues, spec); got != value {
					t.Fatalf("recompose %d => %d", value, got)
				}
				unsigned := make([]uint64, len(digitValues))
				for i := range digitValues {
					unsigned[i] = uint64(digitValues[i])
				}
				if guard, err := evaluateLinfTailGuardF(spec, unsigned); err != nil || guard != 0 {
					t.Fatalf("decomposed guard %d=%d, %v", value, guard, err)
				}
			}
			for _, value := range []int64{-bound - 1, bound + 1, -7320, 7320, -8403, 8403} {
				if _, err := decomposeLinfDigitsShifted(value, spec); err == nil {
					t.Fatalf("out-of-range value %d accepted", value)
				}
			}
		})
	}
}

func TestSignatureShortnessTailGuardAgreesInBaseAndExtensionFields(t *testing.T) {
	const q = uint64(credential.IntGenISISSharedModulusQ)
	profile, ok := kf.LookupSmallWoodFieldProfile(q, 7)
	if !ok {
		t.Fatal("missing retained extension-field profile")
	}
	field, _, err := profile.Validate(nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		encoding credential.SigShortnessEncoding
		tuples   [][]uint64
	}{
		{
			encoding: credential.IntGenISISShortnessEncoding5,
			tuples:   [][]uint64{{0, 0, 0, 0, 0}, {4, 6, 8, 2, 4}, {0, 0, 0, 3, 4}, {4, 6, 8, 8, 4}},
		},
	}
	for _, test := range tests {
		t.Run(string(test.encoding), func(t *testing.T) {
			spec, err := intGenISISUShortnessSpecForOpts(q, int64(credential.IntGenISISNTRUBeta), proofConfig{SigShortnessEncoding: test.encoding})
			if err != nil {
				t.Fatal(err)
			}
			for _, digits := range test.tuples {
				base, err := evaluateLinfTailGuardF(spec, digits)
				if err != nil {
					t.Fatal(err)
				}
				extensionDigits := make([]kf.Elem, len(digits))
				for i, digit := range digits {
					extensionDigits[i] = field.EmbedF(digit)
				}
				var got, left, right kf.Elem
				if err := evaluateLinfTailGuardKInto(field, &got, &left, &right, spec, extensionDigits); err != nil {
					t.Fatal(err)
				}
				if len(got.Limb) != field.Theta || got.Limb[0] != base {
					t.Fatalf("digits=%v extension guard=%v want base %d", digits, got.Limb, base)
				}
				for limb := 1; limb < len(got.Limb); limb++ {
					if got.Limb[limb] != 0 {
						t.Fatalf("digits=%v extension guard has nonzero limb %d", digits, limb)
					}
				}
			}
		})
	}
}

func TestSignatureShortnessTailGuardFactorsHaveSpecifiedSemantics(t *testing.T) {
	const q = uint64(credential.IntGenISISSharedModulusQ)
	tests := []struct {
		encoding credential.SigShortnessEncoding
		left     []uint64
		right    []uint64
	}{
		{
			encoding: credential.IntGenISISShortnessEncoding5,
			left:     []uint64{0, 0, 0, 0, 1},
			right:    []uint64{0, 0, 0, 1, 4, 10, 20, 35, 56},
		},
	}
	for _, test := range tests {
		t.Run(string(test.encoding), func(t *testing.T) {
			spec, err := intGenISISUShortnessSpecForOpts(q, int64(credential.IntGenISISNTRUBeta), proofConfig{SigShortnessEncoding: test.encoding})
			if err != nil {
				t.Fatal(err)
			}
			for digit, want := range test.left {
				if got := evalPoly(spec.Guard.Left.Coeffs, uint64(digit), q); got != want {
					t.Fatalf("left factor(%d)=%d want %d", digit, got, want)
				}
			}
			for digit, want := range test.right {
				if got := evalPoly(spec.Guard.Right.Coeffs, uint64(digit), q); got != want {
					t.Fatalf("right factor(%d)=%d want %d", digit, got, want)
				}
			}
		})
	}
}

func TestSignatureShortnessSemanticDescriptorRejectsSubstitution(t *testing.T) {
	for _, encoding := range []credential.SigShortnessEncoding{
		credential.IntGenISISShortnessEncoding5,
	} {
		t.Run(string(encoding), func(t *testing.T) {
			desc, err := intGenISISUShortnessDescriptorForBoundAndOpts(
				int64(credential.IntGenISISNTRUBeta),
				proofConfig{SigShortnessEncoding: encoding},
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateIntGenISISUShortnessDescriptor(desc); err != nil {
				t.Fatalf("closed descriptor rejected: %v", err)
			}
			mutations := []struct {
				name   string
				mutate func(*intGenISISUShortnessDescriptor)
			}{
				{name: "radix", mutate: func(d *intGenISISUShortnessDescriptor) { d.DigitRadices[0]++ }},
				{name: "weight", mutate: func(d *intGenISISUShortnessDescriptor) { d.DigitWeights[0]++ }},
				{name: "digit-max", mutate: func(d *intGenISISUShortnessDescriptor) { d.DigitMax[0]++ }},
				{name: "guard-id", mutate: func(d *intGenISISUShortnessDescriptor) { d.GuardID = "substituted" }},
				{name: "guard-degree", mutate: func(d *intGenISISUShortnessDescriptor) { d.GuardDegree++ }},
				{name: "offset", mutate: func(d *intGenISISUShortnessDescriptor) { d.Offset-- }},
				{name: "bound", mutate: func(d *intGenISISUShortnessDescriptor) { d.ExactBound-- }},
				{name: "mode", mutate: func(d *intGenISISUShortnessDescriptor) { d.Mode = "substituted" }},
			}
			for _, mutation := range mutations {
				t.Run(mutation.name, func(t *testing.T) {
					bad := desc
					bad.DigitRadices = append([]uint64(nil), desc.DigitRadices...)
					bad.DigitWeights = append([]uint64(nil), desc.DigitWeights...)
					bad.DigitMax = append([]int(nil), desc.DigitMax...)
					mutation.mutate(&bad)
					if err := validateIntGenISISUShortnessDescriptor(bad); err == nil {
						t.Fatal("substituted semantic descriptor accepted")
					}
				})
			}
		})
	}
}

func TestShiftedReconstructionOffsetMatchesBaseAndExtensionFields(t *testing.T) {
	const q = uint64(credential.IntGenISISSharedModulusQ)
	profile, ok := kf.LookupSmallWoodFieldProfile(q, 7)
	if !ok {
		t.Fatal("missing retained extension-field profile")
	}
	field, _, err := profile.Validate(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, encoding := range []credential.SigShortnessEncoding{
		credential.IntGenISISShortnessEncoding5,
	} {
		spec, err := intGenISISUShortnessSpecForOpts(q, int64(credential.IntGenISISNTRUBeta), proofConfig{SigShortnessEncoding: encoding})
		if err != nil {
			t.Fatal(err)
		}
		digits, err := decomposeLinfDigitsShifted(137, spec)
		if err != nil {
			t.Fatal(err)
		}
		base, err := initializeShiftedLinfReconstructionF(q, spec)
		if err != nil {
			t.Fatal(err)
		}
		var extension kf.Elem
		if err := initializeShiftedLinfReconstructionK(field, &extension, spec); err != nil {
			t.Fatal(err)
		}
		for i, digit := range digits {
			base = modAdd(base, modMul(uint64(digit), spec.Weights[i], q), q)
			row := field.EmbedF(uint64(digit))
			field.AddMulBaseInto(&extension, row, spec.Weights[i])
		}
		if base != 137 || len(extension.Limb) != field.Theta || extension.Limb[0] != base {
			t.Fatalf("%q base/extension reconstruction=%d/%v want 137", encoding, base, extension.Limb)
		}
		for limb := 1; limb < len(extension.Limb); limb++ {
			if extension.Limb[limb] != 0 {
				t.Fatalf("%q embedded reconstruction has nonzero limb %d", encoding, limb)
			}
		}

		var arbitrary kf.Elem
		if err := initializeShiftedLinfReconstructionK(field, &arbitrary, spec); err != nil {
			t.Fatal(err)
		}
		expected := make([]uint64, field.Theta)
		expected[0] = q - uint64(spec.Offset)
		for i := range digits {
			coords := make([]uint64, field.Theta)
			for limb := range coords {
				coords[limb] = uint64(1 + i + limb)
				expected[limb] = modAdd(expected[limb], modMul(coords[limb], spec.Weights[i], q), q)
			}
			field.AddMulBaseInto(&arbitrary, field.Phi(coords), spec.Weights[i])
		}
		for limb := range expected {
			if arbitrary.Limb[limb] != expected[limb] {
				t.Fatalf("%q extension limb %d=%d want %d", encoding, limb, arbitrary.Limb[limb], expected[limb])
			}
		}
	}
}

func TestShiftedReconstructionRejectsNonRetainedBoundAndInconsistentInterval(t *testing.T) {
	const q = uint64(credential.IntGenISISSharedModulusQ)
	opts := proofConfig{SigShortnessEncoding: credential.IntGenISISShortnessEncoding5}
	if _, err := intGenISISUShortnessSpecForOpts(q, int64(credential.IntGenISISNTRUBeta)-1, opts); err == nil {
		t.Fatal("shortness spec accepted a bound other than the exact retained bound")
	}

	spec, err := intGenISISUShortnessSpecForOpts(q, int64(credential.IntGenISISNTRUBeta), opts)
	if err != nil {
		t.Fatal(err)
	}
	profile, ok := kf.LookupSmallWoodFieldProfile(q, 7)
	if !ok {
		t.Fatal("missing retained extension-field profile")
	}
	field, _, err := profile.Validate(nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		spec linfSpec
	}{
		{name: "offset", spec: func() linfSpec {
			bad := spec
			bad.Offset--
			return bad
		}()},
		{name: "exact-bound", spec: func() linfSpec {
			bad := spec
			bad.ExactBound--
			return bad
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := initializeShiftedLinfReconstructionF(q, test.spec); err == nil {
				t.Fatal("base-field initializer accepted inconsistent offset/exact-bound")
			}
			var dst kf.Elem
			if err := initializeShiftedLinfReconstructionK(field, &dst, test.spec); err == nil {
				t.Fatal("extension-field initializer accepted inconsistent offset/exact-bound")
			}
		})
	}
}

func TestOnlyClosedSignatureShortnessEncodingIsRecognized(t *testing.T) {
	for _, encoding := range []credential.SigShortnessEncoding{"", "intgenisis-shifted-mixed-radix-5", "custom"} {
		if _, err := intGenISISUShortnessShapeForEncoding(encoding); err == nil {
			t.Fatalf("unsupported encoding %q accepted", encoding)
		}
	}
}

func recomposeLinfDigits(digits []int64, spec linfSpec) int64 {
	value := -spec.Offset
	for i, digit := range digits {
		value += digit * int64(spec.Weights[i])
	}
	return value
}

func enumerateMixedRadixTuples(radices []uint64, visit func([]int64)) {
	digits := make([]int64, len(radices))
	var walk func(int)
	walk = func(lane int) {
		if lane == len(radices) {
			visit(append([]int64(nil), digits...))
			return
		}
		for digit := uint64(0); digit < radices[lane]; digit++ {
			digits[lane] = int64(digit)
			walk(lane + 1)
		}
	}
	walk(0)
}
