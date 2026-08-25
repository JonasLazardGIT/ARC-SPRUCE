package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/internal/artifactio"
)

func TestPublishJSONFilesLeavesNoPartialOutputs(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "a-secret.json")
	occupied := filepath.Join(dir, "z-request.json")
	if err := os.WriteFile(occupied, []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := publishJSONFiles(context.Background(), []jsonOutput{
		{Label: "secret", Path: first, Value: map[string]int{"value": 1}, Perm: 0o600},
		{Label: "request", Path: occupied, Value: map[string]int{"value": 2}, Perm: 0o644},
	})
	if !errors.Is(err, artifactio.ErrExists) {
		t.Fatalf("publish error=%v want ErrExists", err)
	}
	if _, err := os.Lstat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed publication created first output: %v", err)
	}
	data, err := os.ReadFile(occupied)
	if err != nil || string(data) != "existing" {
		t.Fatalf("failed publication changed existing output: data=%q err=%v", data, err)
	}
}

func TestPublishJSONFilesHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "artifact.json")
	err := publishJSONFiles(ctx, []jsonOutput{{Label: "artifact", Path: path, Value: struct{}{}, Perm: 0o644}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("publish error=%v want context cancellation", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled publication created output: %v", err)
	}
}
