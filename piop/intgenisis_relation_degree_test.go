package piop

import (
	"bytes"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func TestIntGenISISRelationDegreeLedger(t *testing.T) {
	bounds, err := computeRelationDegreeBounds(9, 9, 32, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounds.LogicalRow != 32 || bounds.Parallel != 319 ||
		bounds.AggregateWeighted != 319 || bounds.GenericEnvelope != 288 ||
		bounds.DQ != IntGenISISRelationDegreeBounds().DQ {
		t.Fatalf("degree ledger=%+v want row/parallel/aggregate/generic/dQ=32/319/319/288/319", bounds)
	}
}

func TestIntGenISISRelationDQIgnoresPhysicalOpeningGeometry(t *testing.T) {
	ringQ, err := credential.LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}
	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	for _, geometry := range []struct {
		lvcsCols int
		ell      int
	}{
		{lvcsCols: 32, ell: 8},
		{lvcsCols: 41, ell: 13},
		{lvcsCols: 61, ell: 23},
	} {
		opts := proofConfig{NCols: 32, LVCSNCols: geometry.lvcsCols, Ell: geometry.ell, EllPrime: 1}
		got, err := deriveMaskDegree(ringQ, opts, 9, 9, omega)
		if err != nil {
			t.Fatalf("L=%d ell=%d: %v", geometry.lvcsCols, geometry.ell, err)
		}
		if got != IntGenISISRelationDegreeBounds().DQ {
			t.Fatalf("L=%d ell=%d dQ=%d want %d", geometry.lvcsCols, geometry.ell, got, IntGenISISRelationDegreeBounds().DQ)
		}

		rowDegree := geometry.lvcsCols + geometry.ell - 1
		if got, err := verifierRowDegreeBound(&Proof{RowDegreeBound: rowDegree}, geometry.lvcsCols, geometry.ell); err != nil || got != rowDegree {
			t.Fatalf("L=%d ell=%d DECS degree=%d err=%v want %d", geometry.lvcsCols, geometry.ell, got, err, rowDegree)
		}
	}
}

func TestIntGenISISRelationDQRequiresPIOPEvaluationCount(t *testing.T) {
	ringQ, err := credential.LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}
	_, err = deriveMaskDegree(ringQ, proofConfig{NCols: 32, Ell: 8}, 9, 9, make([]uint64, 32))
	if err == nil {
		t.Fatal("missing ell_prime accepted")
	}
}

func TestCanonicalRelationQUsesExactlyThreeHundredTwentyCoefficients(t *testing.T) {
	proof := &Proof{QDegreeBound: IntGenISISRelationDegreeBounds().DQ}
	proof.setQPayload([][]uint64{{1}, {1, 2, 3}})
	if proof.QPayloadCols != 320 {
		t.Fatalf("Q coefficient width=%d want 320", proof.QPayloadCols)
	}
	for row, coeffs := range proof.QPayloadMatrix() {
		if len(coeffs) != 320 {
			t.Fatalf("Q row %d coefficient width=%d want 320", row, len(coeffs))
		}
	}
}

func TestSemanticQRejectsCoefficientAboveCanonicalDegree(t *testing.T) {
	dQ := IntGenISISRelationDegreeBounds().DQ
	atCap := make([]uint64, dQ+1)
	atCap[dQ] = 1
	if err := validateCanonicalSemanticQCoefficients([][]uint64{atCap}, dQ); err != nil {
		t.Fatalf("nonzero coefficient at canonical degree %d rejected: %v", dQ, err)
	}

	aboveCap := make([]uint64, dQ+2)
	aboveCap[dQ+1] = 1
	if err := validateCanonicalSemanticQCoefficients([][]uint64{aboveCap}, dQ); err == nil || !strings.Contains(err.Error(), "above canonical capacity 320") {
		t.Fatalf("coefficient at degree %d error=%v", dQ+1, err)
	}
	for _, cap := range []int{dQ - 1, dQ + 1} {
		if err := validateCanonicalSemanticQCoefficients([][]uint64{atCap}, cap); err == nil || !strings.Contains(err.Error(), "want canonical relation dQ=319") {
			t.Fatalf("noncanonical cap %d error=%v", cap, err)
		}
	}
}

func TestProofSummaryRequiresCanonicalRelationDegreeCaps(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	config, err := NewIssuanceProfileConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	ringQ, err := credential.LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}
	opts := config.options
	base := Proof{
		RingDegree:      int(ringQ.N),
		FSOutputBits:    opts.FSOutputBits,
		Lambda:          opts.Lambda,
		Kappa:           opts.Kappa,
		Theta:           opts.Theta,
		NColsUsed:       opts.NCols,
		PCSNColsUsed:    opts.LVCSNCols,
		LVCSNColsUsed:   opts.LVCSNCols,
		NLeavesUsed:     opts.NLeaves,
		rowLayout:       rowLayout{RingDegree: int(ringQ.N)},
		MaskDegreeBound: IntGenISISRelationDegreeBounds().DQ,
		QDegreeBound:    IntGenISISRelationDegreeBounds().DQ,
	}
	for round := range base.Digests {
		base.Digests[round] = make([]byte, opts.FSOutputBits/8)
	}

	tests := []struct {
		name       string
		maskDegree int
		qDegree    int
		want       string
	}{
		{name: "canonical progresses past cap validation", maskDegree: 319, qDegree: 319, want: "proof has no retained witness geometry"},
		{name: "below", maskDegree: 318, qDegree: 318, want: "want relation dQ=319"},
		{name: "above", maskDegree: 320, qDegree: 320, want: "want relation dQ=319"},
		{name: "unequal", maskDegree: 319, qDegree: 320, want: "degree caps differ"},
		{name: "noncanonical", maskDegree: 382, qDegree: 382, want: "want relation dQ=319"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proof := base
			proof.MaskDegreeBound = test.maskDegree
			proof.QDegreeBound = test.qDegree
			_, err := SummarizeProof(&proof, config, ringQ)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("SummarizeProof error=%v want substring %q", err, test.want)
			}
		})
	}
}

func TestCanonicalRelationMaskSamplesThreeHundredTwentyCoefficients(t *testing.T) {
	ringQ, err := credential.LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}
	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	profile, ok := kf.LookupSmallWoodFieldProfile(ringQ.Modulus[0], 7)
	if !ok {
		t.Fatal("missing theta-7 field profile")
	}
	K, _, err := profile.Validate(omega)
	if err != nil {
		t.Fatal(err)
	}
	dQ := IntGenISISRelationDegreeBounds().DQ
	random := bytes.NewReader(make([]byte, dQ*K.Theta*8))
	masks, err := sampleIndependentMaskPolynomialsK(ringQ, K, 1, dQ, omega, random)
	if err != nil {
		t.Fatal(err)
	}
	if len(masks) != 1 || masks[0] == nil || masks[0].Degree != dQ || len(masks[0].Limbs) != K.Theta {
		t.Fatalf("unexpected canonical mask shape: %+v", masks)
	}
	for limb, coefficients := range masks[0].Limbs {
		if len(coefficients) != 320 {
			t.Fatalf("mask limb %d coefficient width=%d want 320", limb, len(coefficients))
		}
	}
}
