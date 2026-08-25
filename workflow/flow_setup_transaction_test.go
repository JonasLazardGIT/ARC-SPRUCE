package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/internal/artifactio"
)

func TestPublishPublicSetupLeavesNoPartialArtifacts(t *testing.T) {
	root := t.TempDir()
	bPath := filepath.Join(root, "a-b-matrix.json")
	publicPath := filepath.Join(root, "z-public.json")
	if err := os.WriteFile(publicPath, []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := publishPublicSetup(
		context.Background(),
		bPath, []byte("b-matrix"),
		publicPath, []byte("public-parameters"),
	); !errors.Is(err, artifactio.ErrExists) {
		t.Fatalf("conflicting public setup error=%v want ErrExists", err)
	}
	if _, err := os.Lstat(bPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed public setup published B matrix: %v", err)
	}
	occupied, err := os.ReadFile(publicPath)
	if err != nil || string(occupied) != "occupied" {
		t.Fatalf("failed public setup changed existing destination: data=%q err=%v", occupied, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(publicPath) {
		t.Fatalf("failed public setup left unexpected entries: %v", entries)
	}
}

func TestPublishPublicSetupHonorsCancellation(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := publishPublicSetup(
		ctx,
		filepath.Join(root, "B.json"), []byte("b-matrix"),
		filepath.Join(root, "public.json"), []byte("public-parameters"),
	)
	if !errors.Is(err, artifactio.ErrCancelled) {
		t.Fatalf("cancelled public setup error=%v want ErrCancelled", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cancelled public setup left %d directory entries", len(entries))
	}
}
