package piop

import (
	"reflect"
	"testing"
)

func TestProofVTargetsPackingDenseFallbackRoundTrip(t *testing.T) {
	proof := &Proof{
		Theta:         3,
		MaskRowOffset: 10,
	}
	mat := [][]uint64{
		{1, 2, 3, 4},
		{5, 6, 7, 8},
		{9, 10, 11, 12},
		{13, 14, 15, 16},
		{17, 18, 21, 22},
		{19, 20, 23, 24},
	}
	proof.setVTargets(mat)
	if len(proof.VTargetsBits) == 0 {
		t.Fatalf("missing packed VTargets bits")
	}
	if got := proof.VTargetsBits[9]; got != vTargetsDenseMarker {
		t.Fatalf("VTargets marker=%d want %d", got, vTargetsDenseMarker)
	}
	decoded := proof.VTargetsMatrix()
	if !reflect.DeepEqual(decoded, mat) {
		t.Fatalf("decoded dense VTargets mismatch:\n got=%v\nwant=%v", decoded, mat)
	}
	proof.VTargets = nil
	proof.VTargetsBits[9] = 2
	if _, _, _, _, err := unpackProofVTargets(proof.VTargetsBits); err == nil {
		t.Fatal("noncanonical VTargets encoding marker was accepted")
	}
}
