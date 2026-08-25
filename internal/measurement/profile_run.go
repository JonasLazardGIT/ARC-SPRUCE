package measurement

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/workflow"
)

// ProfileRunObservation adds process-local measurements to a normal workflow
// result. Embedding keeps the profiles-run JSON shape stable while leaving
// measurement fields out of the supported workflow API.
type ProfileRunObservation struct {
	workflow.RunProfileResult
	AllocatedBytes uint64            `json:"allocated_bytes"`
	Allocations    uint64            `json:"allocations"`
	ArtifactHashes map[string]string `json:"artifact_hashes"`
}

// ProfileRunObserver captures the process counters immediately before a CLI
// lifecycle run. It is intentionally useful only at the CLI/measurement
// boundary; protocol workflows do not own process-wide counters.
type ProfileRunObserver struct {
	totalAlloc uint64
	mallocs    uint64
}

// BeginProfileRun starts a process-local lifecycle observation.
func BeginProfileRun() ProfileRunObserver {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return ProfileRunObserver{totalAlloc: memory.TotalAlloc, mallocs: memory.Mallocs}
}

// Complete records the allocation delta and hashes the artifacts named by the
// completed workflow result. Hashing occurs after the ending memory snapshot,
// so artifact inspection is not charged to protocol execution.
func (observer ProfileRunObserver) Complete(result workflow.RunProfileResult) (ProfileRunObservation, error) {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	if memory.TotalAlloc < observer.totalAlloc || memory.Mallocs < observer.mallocs {
		return ProfileRunObservation{}, fmt.Errorf("process allocation counters moved backwards")
	}
	hashes, err := hashArtifacts(result.Artifacts)
	if err != nil {
		return ProfileRunObservation{}, err
	}
	return ProfileRunObservation{
		RunProfileResult: result,
		AllocatedBytes:   memory.TotalAlloc - observer.totalAlloc,
		Allocations:      memory.Mallocs - observer.mallocs,
		ArtifactHashes:   hashes,
	}, nil
}

func hashArtifacts(paths map[string]string) (map[string]string, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("profile run returned no artifacts")
	}
	hashes := make(map[string]string, len(paths))
	for name, path := range paths {
		if name == "" || path == "" {
			return nil, fmt.Errorf("profile run returned an unnamed artifact")
		}
		data, err := artifactio.ReadRegularFile(path, 64<<20)
		if err != nil {
			return nil, fmt.Errorf("hash %s artifact: %w", name, err)
		}
		digest := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(digest[:])
	}
	return hashes, nil
}
