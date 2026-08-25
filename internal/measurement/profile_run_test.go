package measurement

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/workflow"
)

var profileRunAllocationSink []byte

func TestProfileRunObserverOwnsArtifactHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proof.bin")
	payload := []byte("canonical proof bytes")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	observer := BeginProfileRun()
	profileRunAllocationSink = make([]byte, 4096)
	t.Cleanup(func() { profileRunAllocationSink = nil })
	observation, err := observer.Complete(workflow.RunProfileResult{
		ProfileID: credential.ProfileID("bq96-32-balanced"),
		Artifacts: map[string]string{"proof": path},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	if got := observation.ArtifactHashes["proof"]; got != hex.EncodeToString(want[:]) {
		t.Fatalf("artifact digest=%q want %x", got, want)
	}
	if observation.AllocatedBytes == 0 || observation.Allocations == 0 {
		t.Fatalf("missing allocation delta: bytes=%d allocations=%d", observation.AllocatedBytes, observation.Allocations)
	}
}

func TestProfileRunObservationKeepsFlatCLIShape(t *testing.T) {
	observation := ProfileRunObservation{
		RunProfileResult: workflow.RunProfileResult{
			ProfileID: credential.ProfileID("bq96-32-balanced"),
			Artifacts: map[string]string{"proof": "/tmp/proof"},
		},
		AllocatedBytes: 1,
		Allocations:    2,
		ArtifactHashes: map[string]string{"proof": strings.Repeat("a", 64)},
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"profile_id"`, `"artifacts"`, `"allocated_bytes"`, `"allocations"`, `"artifact_hashes"`} {
		if !strings.Contains(string(encoded), field) {
			t.Fatalf("flat observation is missing %s: %s", field, encoded)
		}
	}
	if strings.Contains(string(encoded), "RunProfileResult") {
		t.Fatalf("embedded workflow result leaked a wrapper key: %s", encoded)
	}
}

func TestProfileRunObserverRejectsMissingArtifacts(t *testing.T) {
	observer := BeginProfileRun()
	if _, err := observer.Complete(workflow.RunProfileResult{}); err == nil {
		t.Fatal("observer accepted an empty artifact set")
	}
}
