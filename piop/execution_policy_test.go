package piop

import (
	"runtime"
	"testing"
)

func TestExecutionPolicyZeroValueUsesOneMachineBudget(t *testing.T) {
	p := ExecutionPolicy{}
	if err := p.Validate(); err != nil {
		t.Fatalf("zero policy: %v", err)
	}
	want := minInt(runtime.GOMAXPROCS(0), maxExecutionWorkers)
	if got := p.semanticWorkerCount(); got != want || p.decsWorkerCount() != want || p.issuancePlanWorkerCount() != want {
		t.Fatalf("stage budgets semantic/decs/issuance=%d/%d/%d want %d", got, p.decsWorkerCount(), p.issuancePlanWorkerCount(), want)
	}
}

func TestExecutionPolicyFailsClosed(t *testing.T) {
	bad := []ExecutionPolicy{
		{WorkerBudget: -1},
		{WorkerBudget: maxExecutionWorkers + 1},
	}
	for _, policy := range bad {
		if err := policy.Validate(); err == nil {
			t.Fatalf("accepted invalid policy %+v", policy)
		}
	}
}

func TestExecutionPolicyUsesOnePromotedBudget(t *testing.T) {
	p, err := NewExecutionPolicy(15)
	if err != nil {
		t.Fatal(err)
	}
	if p.semanticWorkerCount() != 15 || p.decsWorkerCount() != 15 || p.issuancePlanWorkerCount() != 15 {
		t.Fatalf("unexpected execution policy %+v", p)
	}
}

func TestActiveSHA3BackendMatchesAvailability(t *testing.T) {
	want := SHA3BackendGeneric
	if arm64SHA3BackendAvailable() {
		want = SHA3BackendARM64
	}
	if got := ActiveSHA3Backend(); got != want {
		t.Fatalf("active SHA3 backend=%q want %q", got, want)
	}
}
