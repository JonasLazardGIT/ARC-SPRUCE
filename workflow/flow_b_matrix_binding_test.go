package workflow

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestSetupBindsPublishedBMatrixAndAllowsRelocation(t *testing.T) {
	manifest, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained test profile")
	}
	primitive, ok := credential.LookupIntGenISISProfile(manifest.PrimitiveProfileID)
	if !ok {
		t.Fatal("missing primitive test profile")
	}
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "public.json")
	bPath := filepath.Join(dir, "B.json")
	if err := setupIntGenISISPublicForProfile(
		context.Background(), publicPath, primitive, bPath, &manifest,
		rand.New(rand.NewSource(17)),
	); err != nil {
		t.Fatalf("setup public parameters: %v", err)
	}
	public, err := credential.LoadPublicParams(publicPath)
	if err != nil {
		t.Fatalf("load public parameters: %v", err)
	}
	artifact, err := credential.LoadBMatrixArtifact(bPath)
	if err != nil {
		t.Fatalf("load published B matrix: %v", err)
	}
	wantDigest, err := credential.BMatrixSemanticDigest(artifact, public.Modulus)
	if err != nil {
		t.Fatalf("digest published B matrix: %v", err)
	}
	if public.HashMatrixDigest != wantDigest {
		t.Fatalf("setup bound B digest=%s want %s", public.HashMatrixDigest, wantDigest)
	}
	ringQ, err := credential.LoadRingWithDegree(public.RingDegree)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadBAsNTT(ringQ, public); err != nil {
		t.Fatalf("load setup B matrix: %v", err)
	}

	publicDigest, err := credential.PublicParamsDigest(public)
	if err != nil {
		t.Fatal(err)
	}
	relocatedPath := filepath.Join(dir, "relocated", "same-B.json")
	if err := os.MkdirAll(filepath.Dir(relocatedPath), 0o700); err != nil {
		t.Fatal(err)
	}
	wire, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relocatedPath, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	relocated := public
	relocated.BPath = relocatedPath
	relocatedDigest, err := credential.PublicParamsDigest(relocated)
	if err != nil {
		t.Fatal(err)
	}
	if relocatedDigest != publicDigest {
		t.Fatalf("B path relocation changed public digest: got %s want %s", relocatedDigest, publicDigest)
	}
	if _, err := loadBAsNTT(ringQ, relocated); err != nil {
		t.Fatalf("same semantic B at relocated path was rejected: %v", err)
	}
}

func TestLoadBAsNTTRejectsSameShapeSubstitutionBeforeLift(t *testing.T) {
	manifest, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained test profile")
	}
	primitive, ok := credential.LookupIntGenISISProfile(manifest.PrimitiveProfileID)
	if !ok {
		t.Fatal("missing primitive test profile")
	}
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "public.json")
	bPath := filepath.Join(dir, "B.json")
	if err := setupIntGenISISPublicForProfile(
		context.Background(), publicPath, primitive, bPath, &manifest,
		rand.New(rand.NewSource(23)),
	); err != nil {
		t.Fatalf("setup public parameters: %v", err)
	}
	public, err := credential.LoadPublicParams(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := credential.LoadBMatrixArtifact(bPath)
	if err != nil {
		t.Fatal(err)
	}
	artifact.B[0][0] = (artifact.B[0][0] + 1) % public.Modulus
	substitutedPath := filepath.Join(dir, "substituted-B.json")
	substituted, err := credential.MarshalBMatrixArtifactValue(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(substitutedPath, substituted, 0o600); err != nil {
		t.Fatal(err)
	}
	public.BPath = substitutedPath
	ringQ, err := credential.LoadRingWithDegree(public.RingDegree)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadBAsNTT(ringQ, public); err == nil || !strings.Contains(err.Error(), "semantic digest") {
		t.Fatalf("same-shape B substitution error=%v want semantic digest rejection", err)
	}
}
