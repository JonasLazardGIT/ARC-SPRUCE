package piop

import "testing"

func retainedPRFTraceTestLayout() rowLayout {
	return rowLayout{
		RingDegree: 1024,
		SigCount:   7,
		IntGenISISShowing: &intGenISISShowingRowLayout{
			PRFInputTraceRows:    3,
			PRFInputTraceLogical: 45,
			PRFInputTracePadding: 3,
		},
	}
}

func TestWitnessGeometryUsesRetainedPRFInputTraceRows(t *testing.T) {
	geometry := buildWitnessGeometrySnapshotFromLayout(
		retainedPRFTraceTestLayout(),
		pcsGeometry{LogicalWitnessPolys: 10, BlockCount: 1, WitnessRows: 23},
		10,
		4,
		16,
		16,
		128,
		7,
	)
	if geometry.ActualPRFWitnessPolys != 3 || geometry.ReplayPRFRows != 3 {
		t.Fatalf("PRF rows = actual %d replay %d, want 3/3", geometry.ActualPRFWitnessPolys, geometry.ReplayPRFRows)
	}
	if geometry.PRFLogicalScalars != 45 || geometry.PRFPaddingScalars != 3 {
		t.Fatalf("PRF scalars = logical %d padding %d, want 45/3", geometry.PRFLogicalScalars, geometry.PRFPaddingScalars)
	}
	if geometry.ActualPostSignWitnessPolys != 7 {
		t.Fatalf("post-sign witness rows = %d, want 7", geometry.ActualPostSignWitnessPolys)
	}
}

func TestRetainedPRFInputTraceGeometryByTag(t *testing.T) {
	for _, test := range []struct {
		tagCount int
		logical  int
		padding  int
	}{
		{tagCount: 10, logical: 189, padding: 3},
		{tagCount: 13, logical: 192, padding: 0},
	} {
		layout, err := canonicalPRFInputTraceLayout(100, test.tagCount)
		if err != nil {
			t.Fatalf("tag %d layout: %v", test.tagCount, err)
		}
		if layout.PackedRows != 6 || layout.LogicalScalars != test.logical || layout.PaddingScalars != test.padding {
			t.Fatalf("tag %d geometry = rows %d logical %d padding %d, want 6/%d/%d", test.tagCount, layout.PackedRows, layout.LogicalScalars, layout.PaddingScalars, test.logical, test.padding)
		}
	}
	if _, err := canonicalPRFInputTraceLayout(100, 9); err == nil {
		t.Fatal("unsupported PRF output-width layout accepted")
	}
}
