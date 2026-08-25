package workflow

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestBuildIntGenISISSignatureMatrixCanonicalizesNegatedZero(t *testing.T) {
	ringQ, err := credential.LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}

	const zeroLane = 438
	hNTT := ringQ.NewPoly()
	for i := range hNTT.Coeffs[0] {
		hNTT.Coeffs[0][i] = uint64(i + 1)
	}
	hNTT.Coeffs[0][zeroLane] = 0
	hCoeff := ringQ.NewPoly()
	ringQ.InvNTT(hNTT, hCoeff)
	ntruPublic := [][]int64{make([]int64, ringQ.N)}
	for i, coefficient := range hCoeff.Coeffs[0] {
		ntruPublic[0][i] = int64(coefficient)
	}

	roundTrip := polyFromInt64(ringQ, ntruPublic[0])
	ringQ.NTT(roundTrip, roundTrip)
	if got := roundTrip.Coeffs[0][zeroLane]; got != 0 {
		t.Fatalf("test setup NTT lane %d=%d, want zero", zeroLane, got)
	}

	matrix, err := buildIntGenISISSignatureMatrixFromRows(ringQ, ntruPublic)
	if err != nil {
		t.Fatal(err)
	}
	if got := matrix[0][0].Coeffs[0][zeroLane]; got != 0 {
		t.Fatalf("negated zero NTT lane %d=%d, want canonical zero", zeroLane, got)
	}
	q := ringQ.Modulus[0]
	for lane, coefficient := range matrix[0][0].Coeffs[0] {
		want := uint64(0)
		if h := roundTrip.Coeffs[0][lane]; h != 0 {
			want = q - h
		}
		if coefficient != want {
			t.Fatalf("A[0][0] coefficient %d=%d, want -h=%d modulo %d", lane, coefficient, want, q)
		}
	}
	for row := range matrix {
		for column := range matrix[row] {
			for lane, coefficient := range matrix[row][column].Coeffs[0] {
				if coefficient >= q {
					t.Fatalf("A[%d][%d] coefficient %d=%d is not canonical modulo %d", row, column, lane, coefficient, q)
				}
			}
		}
	}
}
