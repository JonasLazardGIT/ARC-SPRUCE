package kfield

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestGeneratedKernelIsReproducible(t *testing.T) {
	repository, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	temporary := t.TempDir()
	generator := filepath.Join(temporary, "genmul")
	build := exec.Command("go", "build", "-trimpath", "-o", generator, "./internal/kfield/cmd/genmul")
	build.Dir = repository
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build generator: %v\n%s", err, output)
	}
	run := exec.Command(generator)
	run.Dir = temporary
	if output, err := run.CombinedOutput(); err != nil {
		t.Fatalf("run generator: %v\n%s", err, output)
	}
	want, err := os.ReadFile(filepath.Join(repository, "internal", "kfield", "mul_specialized_generated.go"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(temporary, "mul_specialized_generated.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("generated kfield kernel is not reproducible")
	}
}
