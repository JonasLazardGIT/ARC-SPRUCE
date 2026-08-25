package artifactio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWriteFileCreateAndReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "artifact.bin")
	if err := WriteFile(path, []byte("first"), 0o600, CreateOnly); err != nil {
		t.Fatalf("create artifact: %v", err)
	}
	assertArtifact(t, path, "first", 0o600)

	if err := WriteFile(path, []byte("second"), 0o644, Replace); err != nil {
		t.Fatalf("replace artifact: %v", err)
	}
	assertArtifact(t, path, "second", 0o644)
}

func TestWriteFileContextCancellationLeavesNoArtifact(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "artifact.bin")
	if err := WriteFileContext(ctx, path, []byte("value"), 0o600, CreateOnly); !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancelled write error=%v, want ErrCancelled", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled write created destination: %v", err)
	}
}

func TestWriteFileCreateOnlyPreservesExistingArtifact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact.bin")
	if err := WriteFile(path, []byte("original"), 0o600, CreateOnly); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("replacement"), 0o644, CreateOnly); !errors.Is(err, ErrExists) {
		t.Fatalf("create-only error=%v, want ErrExists", err)
	}
	assertArtifact(t, path, "original", 0o600)
}

func TestWriteFileConcurrentCreateHasOneWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact.bin")
	const writers = 12
	start := make(chan struct{})
	results := make(chan error, writers)
	var group sync.WaitGroup
	for i := 0; i < writers; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			<-start
			results <- WriteFile(path, []byte(fmt.Sprintf("writer-%02d", i)), 0o600, CreateOnly)
		}(i)
	}
	close(start)
	group.Wait()
	close(results)

	succeeded := 0
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrExists):
		default:
			t.Fatalf("unexpected concurrent-create error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful writers=%d, want 1", succeeded)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != len("writer-00") {
		t.Fatalf("published partial artifact %q", raw)
	}
}

func TestWriteFileRejectsInvalidInputsAndNonRegularReplacement(t *testing.T) {
	if err := WriteFile("", nil, 0o600, CreateOnly); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("empty-path error=%v", err)
	}
	if err := WriteFile(filepath.Join(t.TempDir(), "x"), nil, 0, CreateOnly); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("zero-mode error=%v", err)
	}
	if err := WriteFile(filepath.Join(t.TempDir(), "x"), nil, 0o600, WriteMode(99)); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("invalid-write-mode error=%v", err)
	}

	dirTarget := filepath.Join(t.TempDir(), "directory")
	if err := os.Mkdir(dirTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(dirTarget, []byte("x"), 0o600, Replace); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("directory replacement error=%v", err)
	}
}

func assertArtifact(t *testing.T, path, want string, mode os.FileMode) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != want {
		t.Fatalf("artifact=%q, want %q", raw, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("artifact mode=%#o, want %#o", got, mode)
	}
}
