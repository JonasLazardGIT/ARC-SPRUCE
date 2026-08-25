package piop

import (
	"strings"
	"testing"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func packedReplayTestInput(t *testing.T, theta, lvcsNCols, witnessLayers int) evalKInput {
	t.Helper()
	const (
		q           = uint64(1017857)
		logicalRows = 486
	)
	profile, ok := kf.LookupSmallWoodFieldProfile(q, theta)
	if !ok {
		t.Fatal("missing retained theta=7 field profile")
	}
	K, _, err := profile.Validate([]uint64{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	// Each theta-row layer carries LVCSNCols logical witnesses by columns, so
	// the layers authenticate all 486 relation rows even when the complete
	// physical PCS matrix contains fewer than 486 rows.
	vTargets := make([][]uint64, witnessLayers*theta)
	for i := range vTargets {
		vTargets[i] = make([]uint64, lvcsNCols)
	}
	zero := K.Zero()
	one := K.One()
	return evalKInput{
		K: K,
		KPoints: [][]uint64{
			append([]uint64(nil), one.Limb...),
		},
		VTargets:   vTargets,
		QK:         []*kPoly{newZeroKPoly(theta, 1)},
		MaskValues: []kf.Elem{zero},
		GammaPrimeK: [][][]kScalar{{{
			make(kScalar, theta),
		}}},
		GammaAggK: [][]kScalar{{}},
		Eval: func(_ kf.Elem, rows []kf.Elem) ([]kf.Elem, []kf.Elem, error) {
			if len(rows) != logicalRows {
				t.Fatalf("logical replay rows=%d want %d", len(rows), logicalRows)
			}
			return []kf.Elem{K.Zero()}, nil, nil
		},
		WitnessCount: logicalRows,
	}
}

func TestRetainedConstraintReplayUsesPackedLogicalCapacity(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		theta, columns, layers int
		physicalRows           int
	}{
		{name: "theta7-speed", theta: 7, columns: 49, layers: 10, physicalRows: 460},
		{name: "theta10-speed", theta: 10, columns: 56, layers: 9, physicalRows: 478},
		{name: "theta13-size", theta: 13, columns: 61, layers: 8, physicalRows: 477},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.physicalRows >= 486 {
				t.Fatal("test case no longer exercises physical/logical width separation")
			}
			if capacity := tc.columns * tc.layers; capacity < 486 {
				t.Fatalf("packed logical capacity=%d want at least 486", capacity)
			}
			if err := evaluateRetainedConstraintsOnKPoints(
				packedReplayTestInput(t, tc.theta, tc.columns, tc.layers),
			); err != nil {
				t.Fatalf("packed logical replay failed: %v", err)
			}
		})
	}
}

func TestRetainedConstraintReplayRejectsChallengeWidthMismatch(t *testing.T) {
	in := packedReplayTestInput(t, 7, 49, 10)
	in.GammaPrimeK[0] = nil
	err := evaluateRetainedConstraintsOnKPoints(in)
	if err == nil || !strings.Contains(err.Error(), "constraint count 0 want 1") {
		t.Fatalf("challenge-width error=%v", err)
	}
}
