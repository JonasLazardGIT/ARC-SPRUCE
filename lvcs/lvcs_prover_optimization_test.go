package lvcs

import (
	"reflect"
	"runtime"
	"testing"

	"arc-spruce.invalid/artifact/internal/modarith"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func TestEvaluateTailLinearFormsParallelMatchesReference(t *testing.T) {
	const (
		q     = uint64(1017857)
		nrows = 41
		m     = 8
		ell   = 2048
	)
	ringQ, err := ring.NewRing(16, []uint64{q})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	rows := make([]RowInput, nrows)
	for j := range rows {
		rows[j].tail = make([]uint64, ell)
		for i := range rows[j].tail {
			value := uint64((j*7919 + i*104729 + 17) % int(q))
			if (i+j)%97 == 0 {
				value += 2 * q
			}
			rows[j].tail[i] = value
		}
	}
	coefficientRows := make([][]uint64, m)
	for k := range coefficientRows {
		coefficientRows[k] = make([]uint64, nrows)
		for j := range coefficientRows[k] {
			value := uint64((k*65537 + j*8191 + 3) % int(q))
			if (k+j)%11 == 0 {
				value += q
			}
			coefficientRows[k][j] = value
		}
	}
	prover := &ProverKey{rows: rows, tailLength: ell, workerCount: 1}
	want := make([][]uint64, m)
	for k := range want {
		want[k] = make([]uint64, ell)
		for j := 0; j < nrows; j++ {
			for i := 0; i < ell; i++ {
				want[k][i] = modarith.MulAdd(want[k][i], coefficientRows[k][j], rows[j].tail[i], q)
			}
		}
	}

	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	serial, err := EvaluateTailLinearForms(ringQ, prover, coefficientRows)
	if err != nil {
		t.Fatalf("serial EvaluateTailLinearForms: %v", err)
	}
	runtime.GOMAXPROCS(4)
	prover.workerCount = 4
	parallel, err := EvaluateTailLinearForms(ringQ, prover, coefficientRows)
	if err != nil {
		t.Fatalf("parallel EvaluateTailLinearForms: %v", err)
	}
	if !reflect.DeepEqual(serial, want) {
		t.Fatal("serial tail evaluation differs from reduced reference")
	}
	if !reflect.DeepEqual(parallel, want) {
		t.Fatal("parallel tail evaluation differs from reduced reference")
	}
}

func BenchmarkEvaluateTailLinearForms(b *testing.B) {
	const (
		q     = uint64(1017857)
		nrows = 428
		m     = 70
		ell   = 9
	)
	ringQ, err := ring.NewRing(16, []uint64{q})
	if err != nil {
		b.Fatalf("NewRing: %v", err)
	}
	rows := make([]RowInput, nrows)
	for j := range rows {
		rows[j].tail = make([]uint64, ell)
		for i := range rows[j].tail {
			rows[j].tail[i] = uint64((j*7919 + i*104729 + 17) % int(q))
		}
	}
	coefficientRows := make([][]uint64, m)
	for k := range coefficientRows {
		coefficientRows[k] = make([]uint64, nrows)
		for j := range coefficientRows[k] {
			coefficientRows[k][j] = uint64((k*65537 + j*8191 + 3) % int(q))
		}
	}
	prover := &ProverKey{rows: rows, tailLength: ell, workerCount: runtime.GOMAXPROCS(0)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EvaluateTailLinearForms(ringQ, prover, coefficientRows); err != nil {
			b.Fatalf("EvaluateTailLinearForms: %v", err)
		}
	}
}
