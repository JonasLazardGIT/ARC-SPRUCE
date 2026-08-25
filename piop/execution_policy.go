package piop

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/cpu"
)

// SHA3Backend names a local hashing implementation. It is operational only:
// selecting a backend never changes domains, framing, or requested widths.
type SHA3Backend string

const (
	SHA3BackendGeneric SHA3Backend = "generic"
	SHA3BackendARM64   SHA3Backend = "arm64-sha3"
)

const maxExecutionWorkers = 64

// ExecutionPolicy contains the single bounded, non-cryptographic worker
// budget shared by every proof stage. Its zero value uses GOMAXPROCS.
type ExecutionPolicy struct {
	WorkerBudget int `json:"worker_budget,omitempty"`
}

func (p ExecutionPolicy) Validate() error {
	if p.WorkerBudget < 0 || p.WorkerBudget > maxExecutionWorkers {
		return fmt.Errorf("PIOP: worker budget=%d outside [0,%d]", p.WorkerBudget, maxExecutionWorkers)
	}
	return nil
}

func (p ExecutionPolicy) effectiveBudget() int {
	workers := p.WorkerBudget
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers < 1 {
		return 1
	}
	if workers > maxExecutionWorkers {
		return maxExecutionWorkers
	}
	return workers
}

func (p ExecutionPolicy) decsWorkerCount() int {
	return p.effectiveBudget()
}

func (p ExecutionPolicy) semanticWorkerCount() int {
	return p.effectiveBudget()
}

func (p ExecutionPolicy) issuancePlanWorkerCount() int {
	return p.effectiveBudget()
}

// arm64CPUHasSHA3Instructions is a capability fact, not a promotion decision.
func arm64CPUHasSHA3Instructions() bool {
	return runtime.GOARCH == "arm64" && cpu.ARM64.HasSHA3
}

// arm64SHA3BackendAvailable reports whether the standard-library SHAKE
// implementation selected by the pinned Go toolchain uses Apple's ARMv8.2
// SHA-3 instructions. Go deliberately enables this implementation only on
// Darwin: on other ARM64 platforms the instructions can be slower than the
// portable implementation.
func arm64SHA3BackendAvailable() bool {
	return runtime.GOOS == "darwin" && arm64CPUHasSHA3Instructions()
}

// ActiveSHA3Backend reports the implementation selected automatically by the
// standard library. This is evidence metadata only; backend selection is not
// transcript-bound and never changes framing, domains, or output widths.
func ActiveSHA3Backend() SHA3Backend {
	if arm64SHA3BackendAvailable() {
		return SHA3BackendARM64
	}
	return SHA3BackendGeneric
}

// NewExecutionPolicy returns the maintained protocol execution policy. Every
// stage shares one machine-sized budget; chunking and hardware selection are
// internal implementation details.
func NewExecutionPolicy(workers int) (ExecutionPolicy, error) {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	p := ExecutionPolicy{WorkerBudget: workers}
	if err := p.Validate(); err != nil {
		return ExecutionPolicy{}, err
	}
	return p, nil
}
