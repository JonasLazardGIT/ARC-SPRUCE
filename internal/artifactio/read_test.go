package artifactio

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularFileHonorsBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("bounded"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadRegularFile(path, int64(len("bounded")))
	if err != nil {
		t.Fatalf("read exact bound: %v", err)
	}
	if string(data) != "bounded" {
		t.Fatalf("read data=%q, want bounded", data)
	}
	if _, err := ReadRegularFile(path, int64(len("bounded")-1)); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("undersized bound error=%v, want ErrInvalidSource", err)
	}
}

func TestReadRegularFileRejectsInvalidKinds(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("value"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"directory": root, "symlink": link} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadRegularFile(path, 64); !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("error=%v, want ErrInvalidSource", err)
			}
		})
	}
	if _, err := ReadRegularFile("", 64); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("empty path error=%v, want ErrInvalidSource", err)
	}
	if _, err := ReadRegularFile(target, 0); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("zero bound error=%v, want ErrInvalidSource", err)
	}
}
