package workflow

import (
	"encoding/json"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
)

func TestLoadRetainedNTRUParamsRequiresExactIdentity(t *testing.T) {
	const (
		degree  = 1024
		modulus = uint64(1017857)
		beta    = uint64(6142)
	)

	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	writeParams := func(name string, q, bound uint64, boundManifest string) string {
		t.Helper()
		params, err := ntruartifact.NewSystemParams(degree, q, bound)
		if boundManifest != "" {
			params, err = ntruartifact.NewProfileBoundSystemParams(degree, q, bound, string(profile.ID), boundManifest)
		}
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		disk := struct {
			Schema         string `json:"schema"`
			ParamsDigest   string `json:"params_digest"`
			N              int    `json:"n"`
			Q              uint64 `json:"q"`
			K              int    `json:"k"`
			Beta           uint64 `json:"beta"`
			Bound          uint64 `json:"bound"`
			ProfileID      string `json:"profile_id,omitempty"`
			ManifestDigest string `json:"manifest_digest,omitempty"`
		}{params.Schema, params.ParamsDigest, params.N, params.Q, bits.Len64(params.Q - 1), params.Beta, params.Beta, params.ProfileID, params.ManifestDigest}
		encoded, err := json.MarshalIndent(disk, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(encoded, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	exactPath := writeParams("exact.json", modulus, beta, manifestDigest)
	exact, err := loadRetainedNTRUParams(exactPath, degree, modulus, profile)
	if err != nil {
		t.Fatalf("load exact retained params: %v", err)
	}
	want, err := ntruartifact.NewProfileBoundSystemParams(degree, modulus, beta, string(profile.ID), manifestDigest)
	if err != nil {
		t.Fatal(err)
	}
	if exact != want {
		t.Fatalf("loaded params=%+v want %+v", exact, want)
	}

	wrongQPath := writeParams("wrong-q.json", modulus+2, beta, manifestDigest)
	if _, err := loadRetainedNTRUParams(wrongQPath, degree, modulus, profile); err == nil || !strings.Contains(err.Error(), "want retained q") {
		t.Fatalf("wrong-q error=%v", err)
	}

	wrongBetaPath := writeParams("wrong-beta.json", modulus, beta+1, manifestDigest)
	if _, err := loadRetainedNTRUParams(wrongBetaPath, degree, modulus, profile); err == nil || !strings.Contains(err.Error(), "want retained beta") {
		t.Fatalf("wrong-beta error=%v", err)
	}

	unboundPath := writeParams("unbound.json", modulus, beta, "")
	if _, err := loadRetainedNTRUParams(unboundPath, degree, modulus, profile); err == nil || !strings.Contains(err.Error(), "want retained digest") {
		t.Fatalf("unbound setup error=%v", err)
	}

	mismatchedPath := writeParams("mismatched.json", modulus, beta, strings.Repeat("0", len(manifestDigest)))
	if _, err := loadRetainedNTRUParams(mismatchedPath, degree, modulus, profile); err == nil || !strings.Contains(err.Error(), "want retained digest") {
		t.Fatalf("mismatched-manifest setup error=%v", err)
	}
}
