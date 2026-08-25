package credential

import "testing"

func TestLoadRingWithDegreeRequiresExplicitRetainedDegree(t *testing.T) {
	for _, degree := range []int{0, 512, -1} {
		if _, err := LoadRingWithDegree(degree); err == nil {
			t.Fatalf("LoadRingWithDegree(%d) accepted an unsupported degree", degree)
		}
	}
	ringQ, err := LoadRingWithDegree(1024)
	if err != nil {
		t.Fatal(err)
	}
	if ringQ.N != 1024 {
		t.Fatalf("ring degree=%d want 1024", ringQ.N)
	}
}
