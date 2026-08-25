package credential

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/commitment"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func chdirForCredentialTest(t *testing.T) {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatalf("chdir %s: %v", root, err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(cwd)
	})
}

func TestPublicParamsRoundTripAndLift(t *testing.T) {
	chdirForCredentialTest(t)
	ringQ, err := ring.NewRing(1024, []uint64{IntGenISISSharedModulusQ})
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	public := testProfilePublicParams(t, ProfileID("bq96-32-size"))
	path := filepath.Join(t.TempDir(), "credential_public.json")
	wantBytes, err := MarshalPublicParams(public)
	if err != nil {
		t.Fatalf("marshal public params: %v", err)
	}
	if err := os.WriteFile(path, wantBytes, 0o644); err != nil {
		t.Fatalf("write public params fixture: %v", err)
	}
	loaded, err := LoadPublicParams(path)
	if err != nil {
		t.Fatalf("load public params: %v", err)
	}
	if loaded.BoundB != public.BoundB || loaded.BPath != public.BPath || loaded.HashMatrixDigest != public.HashMatrixDigest || loaded.X0Len != public.X0Len || loaded.TargetDim != public.TargetDim || loaded.ManifestDigest != public.ManifestDigest || loaded.RateLimitPolicy != intGenISISRateLimitPolicy() {
		t.Fatalf("loaded public params mismatch: got %+v want %+v", loaded, public)
	}
	params, err := loaded.ToIssuanceParams(ringQ)
	if err != nil {
		t.Fatalf("lift public params: %v", err)
	}
	if len(params.CM) != len(public.CM) || len(params.AS) != len(public.AS) {
		t.Fatalf("lifted commitment matrices dims=%d/%d want %d/%d", len(params.CM), len(params.AS), len(public.CM), len(public.AS))
	}
}

func TestPublicParamsTranscriptBindingIsClosedAndIndependentlyOwned(t *testing.T) {
	chdirForCredentialTest(t)
	public := testProfilePublicParams(t, ProfileID("bq128-64-balanced"))
	first, err := public.TranscriptBinding()
	if err != nil {
		t.Fatal(err)
	}
	if first.ProfileID != public.ProfileID || first.ManifestDigest != public.ManifestDigest ||
		first.RelationID != public.RelationID || first.LayoutID != public.LayoutID ||
		first.RateLimitPolicy != public.RateLimitPolicy {
		t.Fatalf("transcript binding does not match public parameters: %+v", first)
	}
	if len(first.FieldProfile) == 0 || len(first.PRFParameters) == 0 || len(first.ProfileManifest) == 0 {
		t.Fatal("transcript binding omitted fixed profile material")
	}
	first.FieldProfile[0] ^= 0xff
	first.PRFParameters[0] ^= 0xff
	first.ProfileManifest[0] ^= 0xff
	second, err := public.TranscriptBinding()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.FieldProfile, second.FieldProfile) || bytes.Equal(first.PRFParameters, second.PRFParameters) ||
		bytes.Equal(first.ProfileManifest, second.ProfileManifest) {
		t.Fatal("transcript binding exposed shared mutable storage")
	}
	public.ManifestDigest = "wrong"
	if _, err := public.TranscriptBinding(); err == nil {
		t.Fatal("transcript binding accepted mismatched manifest digest")
	}
}

func TestPublicParamsRejectUnknownFields(t *testing.T) {
	chdirForCredentialTest(t)
	public := testProfilePublicParams(t, ProfileID("bq96-32-size"))
	path := filepath.Join(t.TempDir(), "public.json")
	encoded, err := MarshalPublicParams(public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o644); err != nil {
		t.Fatal(err)
	}
	encoded = bytes.TrimSpace(encoded)
	encoded = append(encoded[:len(encoded)-1], []byte(",\"unknown_field\":7}\n")...)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicParams(path); err == nil {
		t.Fatal("unknown public-parameter field was accepted")
	}
}

func TestPublicParamsUseSemanticFieldNames(t *testing.T) {
	chdirForCredentialTest(t)
	public := testProfilePublicParams(t, ProfileID("bq96-32-size"))
	encoded, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range [][]byte{
		[]byte(`"modulus"`), []byte(`"message_commitment_matrix"`),
		[]byte(`"secret_commitment_matrix"`), []byte(`"hash_matrix_path"`),
		[]byte(`"hash_matrix_digest"`),
		[]byte(`"primitive_bound"`), []byte(`"hash_preimage_x0_length"`),
		[]byte(`"target_dimension"`),
	} {
		if !bytes.Contains(encoded, required) {
			t.Fatalf("public parameters omitted semantic field %s", required)
		}
	}
}

func TestPublicParamsDigestExcludesRoutingPaths(t *testing.T) {
	chdirForCredentialTest(t)
	public := testProfilePublicParams(t, ProfileID("bq128-64-balanced"))
	want, err := PublicParamsDigest(public)
	if err != nil {
		t.Fatal(err)
	}
	relocated := public
	relocated.BPath = filepath.Join("relocated", "source", filepath.Base(public.BPath))
	got, err := PublicParamsDigest(relocated)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("routing-path relocation changed public digest: got %s want %s", got, want)
	}

	mutated := public
	mutated.CM = cloneCoeffMatrixForTest(public.CM)
	mutated.CM[0][0][0] = 1
	changed, err := PublicParamsDigest(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if changed == want {
		t.Fatal("semantic matrix mutation did not change public digest")
	}

	mutated = public
	mutated.HashMatrixDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	changed, err = PublicParamsDigest(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if changed == want {
		t.Fatal("hash-matrix digest mutation did not change public digest")
	}
}

func TestPublicParamsRequireCanonicalHashMatrixDigest(t *testing.T) {
	chdirForCredentialTest(t)
	public := testProfilePublicParams(t, ProfileID("bq96-32-size"))
	for name, mutate := range map[string]func(*PublicParams){
		"missing":   func(value *PublicParams) { value.HashMatrixDigest = "" },
		"uppercase": func(value *PublicParams) { value.HashMatrixDigest = "A" + value.HashMatrixDigest[1:] },
		"short":     func(value *PublicParams) { value.HashMatrixDigest = value.HashMatrixDigest[:62] },
		"non-hex":   func(value *PublicParams) { value.HashMatrixDigest = strings.Repeat("z", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := public
			mutate(&mutated)
			if _, err := MarshalPublicParams(mutated); err == nil {
				t.Fatal("accepted invalid hash_matrix_digest")
			}
		})
	}

	encoded, err := MarshalPublicParams(public)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	delete(object, "hash_matrix_digest")
	missing, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "missing-hash-matrix-digest.json")
	if err := os.WriteFile(path, missing, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicParams(path); err == nil {
		t.Fatal("public parameters without hash_matrix_digest were accepted")
	}
}

func cloneCoeffMatrixForTest(input commitment.CoeffMatrix) commitment.CoeffMatrix {
	out := make(commitment.CoeffMatrix, len(input))
	for row := range input {
		out[row] = make([][]uint64, len(input[row]))
		for column := range input[row] {
			out[row][column] = append([]uint64(nil), input[row][column]...)
		}
	}
	return out
}

func testProfilePublicParams(t testing.TB, profileID ProfileID) PublicParams {
	t.Helper()
	manifest, ok := LookupProfile(profileID)
	if !ok {
		t.Fatalf("missing profile %q", profileID)
	}
	profile, ok := LookupIntGenISISProfile(manifest.PrimitiveProfileID)
	if !ok {
		t.Fatalf("missing primitive profile %q", manifest.PrimitiveProfileID)
	}
	matrix := func(rows, cols int) commitment.CoeffMatrix {
		out := make(commitment.CoeffMatrix, rows)
		for i := range out {
			out[i] = make([][]uint64, cols)
			for j := range out[i] {
				out[i][j] = make([]uint64, profile.N)
			}
		}
		return out
	}
	public := PublicParams{
		Modulus:              profile.Q,
		HashRelation:         HashRelationBBTran,
		BPath:                filepath.Join("internal", "source_data", "Bmatrix."+profile.Name+".json"),
		BoundB:               profile.B,
		CommitmentBound:      profile.B,
		EllM:                 profile.EllM,
		KS:                   profile.KS,
		NC:                   profile.NC,
		EllMuSig:             profile.EllMuSig,
		EllX0:                profile.EllX0,
		EllX1:                profile.EllX1,
		HashInputBound:       profile.HashInputBound,
		SignaturePreimageLen: profile.SignaturePreimageLen,
		MLWEHidingBits:       profile.MLWEHidingBits,
		MSISBindingBits:      profile.MSISBindingBits,
		CommitmentSecurity:   profile.CommitmentSecurity.ClonePtr(),
		X0Len:                profile.EllX0,
		TargetDim:            profile.NC,
		RingDegree:           profile.N,
		CM:                   matrix(profile.NC, profile.EllM),
		AS:                   matrix(profile.NC, profile.KS),
	}
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	bArtifactPath := filepath.Join(filepath.Clean(filepath.Join(filepath.Dir(testFile), "..")), public.BPath)
	bArtifact, err := LoadBMatrixArtifact(bArtifactPath)
	if err != nil {
		t.Fatalf("load test B matrix: %v", err)
	}
	public.HashMatrixDigest, err = BMatrixSemanticDigest(bArtifact, profile.Q)
	if err != nil {
		t.Fatalf("digest test B matrix: %v", err)
	}
	if err := public.BindProfile(manifest); err != nil {
		t.Fatal(err)
	}
	return public
}

func TestGenerateUniformCoeffMatrixNotIdentityLike(t *testing.T) {
	chdirForCredentialTest(t)
	ringQ, err := ring.NewRing(1024, []uint64{IntGenISISSharedModulusQ})
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	matrix, err := commitment.GenerateUniformCoeffMatrixWithReader(ringQ, 3, 3, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatalf("generate coeff matrix: %v", err)
	}
	identityLike := true
	for i := range matrix {
		for j := range matrix[i] {
			for k, coeff := range matrix[i][j] {
				want := uint64(0)
				if i == j && k == 0 {
					want = 1
				}
				if coeff != want {
					identityLike = false
					break
				}
			}
			if !identityLike {
				break
			}
		}
		if !identityLike {
			break
		}
	}
	if identityLike {
		t.Fatal("generated uniform matrix matched the identity-like fixture")
	}
}
