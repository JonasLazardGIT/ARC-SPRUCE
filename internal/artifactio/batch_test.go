package artifactio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateBatchPublishesCompleteFiles(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "a", "first")
	second := filepath.Join(root, "b", "second")
	batch, err := NewCreateBatch(context.Background(), []File{
		{Path: second, Data: []byte("second"), Perm: 0o644},
		{Path: first, Data: []byte("first"), Perm: 0o600},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{first, second} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("batch published %q before commit: %v", path, err)
		}
	}
	if err := batch.Commit(); err != nil {
		t.Fatal(err)
	}
	assertArtifact(t, first, "first", 0o600)
	assertArtifact(t, second, "second", 0o644)
	if err := batch.Commit(); err != nil {
		t.Fatalf("idempotent commit: %v", err)
	}
}

func TestCreateBatchRejectsDuplicatesAndRollsBackConflict(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "same")
	if _, err := NewCreateBatch(context.Background(), []File{
		{Path: path, Data: []byte("a"), Perm: 0o600},
		{Path: path, Data: []byte("b"), Perm: 0o600},
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("duplicate batch error=%v", err)
	}

	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	batch, err := NewCreateBatch(context.Background(), []File{
		{Path: first, Data: []byte("first"), Perm: 0o600},
		{Path: second, Data: []byte("second"), Perm: 0o600},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(); !errors.Is(err, ErrExists) {
		t.Fatalf("conflicting commit error=%v, want ErrExists", err)
	}
	if _, err := os.Lstat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed batch retained first destination: %v", err)
	}
	assertArtifact(t, second, "occupied", 0o600)
}

func TestCreateBatchCancellationAndAbortLeaveNoOutputs(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	path := filepath.Join(root, "artifact")
	batch, err := NewCreateBatch(ctx, []File{{Path: path, Data: []byte("value"), Perm: 0o600}})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := batch.Commit(); !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancelled batch error=%v", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled batch created destination: %v", err)
	}
}

func TestBatchRollbackRemovesOnlyItsOwnInode(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "staged")
	destination := filepath.Join(root, "published")
	if err := os.WriteFile(source, []byte("batch"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	staged := stagedFile{file: File{Path: destination}, identity: identity}
	if err := os.Link(source, destination); err != nil {
		t.Fatal(err)
	}
	if err := removePublishedIfOwned(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned destination survived rollback: %v", err)
	}

	if err := os.WriteFile(destination, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removePublishedIfOwned(staged); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(destination)
	if err != nil || string(data) != "replacement" {
		t.Fatalf("rollback changed a replacement: data=%q err=%v", data, err)
	}
}
