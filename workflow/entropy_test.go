package workflow

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"golang.org/x/crypto/sha3"
)

type deterministicTestEntropy struct{ seed []byte }

func (source deterministicTestEntropy) Reader(purpose string) (io.Reader, error) {
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("spruce workflow deterministic test entropy\x00"))
	_, _ = xof.Write(source.seed)
	_, _ = xof.Write([]byte{0})
	_, _ = xof.Write([]byte(purpose))
	return xof, nil
}

type failingTestEntropy struct{ err error }

func (source failingTestEntropy) Reader(string) (io.Reader, error) { return nil, source.err }

func TestExplicitEntropyIsStableAndPurposeSeparated(t *testing.T) {
	source := deterministicTestEntropy{seed: []byte("fixed workflow seed")}
	first, err := entropyReader(source, "issuance")
	if err != nil {
		t.Fatal(err)
	}
	second, err := entropyReader(source, "issuance")
	if err != nil {
		t.Fatal(err)
	}
	other, err := entropyReader(source, "showing")
	if err != nil {
		t.Fatal(err)
	}
	left, right, separated := make([]byte, 256), make([]byte, 256), make([]byte, 256)
	if _, err := io.ReadFull(first, left); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(second, right); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(other, separated); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Fatal("same explicit seed and purpose produced different entropy")
	}
	if bytes.Equal(left, separated) {
		t.Fatal("distinct entropy purposes shared a stream")
	}
}

func TestEngineEntropyFailureDoesNotCreatePublicArtifacts(t *testing.T) {
	sourceErr := errors.New("entropy unavailable")
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	engine.entropy = failingTestEntropy{err: sourceErr}
	dir := t.TempDir()
	_, err = engine.SetupPublic(context.Background(), SetupPublicRequest{
		ProfileID: credential.ProfileID("bq96-32-speed"),
		Workspace: dir,
	})
	if !errors.Is(err, sourceErr) {
		t.Fatalf("entropy failure=%v want %v", err, sourceErr)
	}
	if matches, globErr := filepath.Glob(filepath.Join(dir, "public", "*")); globErr != nil || len(matches) != 0 {
		t.Fatalf("entropy failure left public artifacts=%v err=%v", matches, globErr)
	}
}
