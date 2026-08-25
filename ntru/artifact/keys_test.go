package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/ntru/keys"
)

func overwriteJSONForTest(t testing.TB, path string, value any) {
	t.Helper()
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadSignatureForTest(path string) (*keys.Signature, error) {
	var signature keys.Signature
	if err := readJSON(path, &signature); err != nil {
		return nil, err
	}
	if err := keys.ValidateSignature(&signature); err != nil {
		return nil, err
	}
	return &signature, nil
}

func TestArtifactWritersPreserveJSONAndUseExplicitPermissions(t *testing.T) {
	dir := t.TempDir()
	params, pk, sk := testRetainedSetup(t)
	paramsPath := filepath.Join(dir, "params.json")
	publicPath := filepath.Join(dir, "public.json")
	privatePath := filepath.Join(dir, "private.json")
	if err := SaveSetup(context.Background(), paramsPath, publicPath, privatePath, params, pk, sk); err != nil {
		t.Fatal(err)
	}
	paramsJSON, err := marshalParams(params)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(paramsPath); err != nil || !bytes.Equal(got, paramsJSON) {
		t.Fatalf("serialized parameter artifact changed: err=%v", err)
	}
	assertJSONArtifact(t, publicPath, pk, 0o644)
	assertJSONArtifact(t, privatePath, sk, 0o600)

	sig := testSignature(t)
	signaturePath := filepath.Join(dir, "signature.json")
	if err := saveSignatureForTest(signaturePath, sig); err != nil {
		t.Fatal(err)
	}
	assertJSONArtifact(t, signaturePath, sig, 0o644)
}

func assertJSONArtifact(t *testing.T, path string, value any, wantMode os.FileMode) {
	t.Helper()
	var want bytes.Buffer
	encoder := json.NewEncoder(&want)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("serialized artifact bytes changed\ngot:  %q\nwant: %q", got, want.Bytes())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if gotMode := info.Mode().Perm(); gotMode != wantMode {
		t.Fatalf("artifact mode=%#o want %#o", gotMode, wantMode)
	}
}

func saveSignatureForTest(path string, signature *keys.Signature) error {
	data, err := MarshalSignature(signature)
	if err != nil {
		return err
	}
	return artifactio.WriteFile(path, data, 0o644, artifactio.CreateOnly)
}

func testPublicKey(t *testing.T) *keys.PublicKey {
	t.Helper()
	pk := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: strings.Repeat("ab", 32),
		N:            2,
		Q:            "11",
		HCoeffs:      []int64{-1, 2},
	}
	if err := keys.BindPublicKey(pk); err != nil {
		t.Fatal(err)
	}
	if pk.KeyID != "93443cd661dfebfb452e25255672ff1c5bcd5538c9cea90610dc9fd01dcb98f5" {
		t.Fatalf("canonical public key ID=%s", pk.KeyID)
	}
	return pk
}

func testPrivateKey(public *keys.PublicKey) *keys.PrivateKey {
	return &keys.PrivateKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: public.ParamsDigest,
		PublicKeyID:  public.KeyID,
		N:            public.N,
		Q:            public.Q,
		F:            []int64{1, 0},
		G:            []int64{0, 1},
		Fsmall:       []int64{1, 0},
		Gsmall:       []int64{0, 1},
	}
}

func TestPublicKeyRoundTripAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "public.json")
	params, pk, private := testRetainedSetup(t)
	if err := SaveSetup(context.Background(), filepath.Join(dir, "params.json"), path, filepath.Join(dir, "private.json"), params, pk, private); err != nil {
		t.Fatalf("save public key: %v", err)
	}
	got, err := LoadPublicKey(path)
	if err != nil {
		t.Fatalf("load public key: %v", err)
	}
	if got.KeyID != pk.KeyID || got.ParamsDigest != pk.ParamsDigest {
		t.Fatalf("lost public key bindings: %+v", got)
	}

	got.HCoeffs[0]++
	overwriteJSONForTest(t, path, got)
	if _, err := LoadPublicKey(path); err == nil {
		t.Fatal("accepted public key coefficients under stale key ID")
	}
}

func TestKeysRejectWrongSchemaAndMissingPairBinding(t *testing.T) {
	pk := testPublicKey(t)
	wrongPublic := *pk
	wrongPublic.Schema = "invalid"
	if err := keys.ValidatePublicKey(&wrongPublic); err == nil {
		t.Fatalf("wrong-schema public-key error=%v", err)
	}
	sk := testPrivateKey(pk)
	if err := keys.ValidatePrivateKey(sk); err != nil {
		t.Fatalf("valid private artifact: %v", err)
	}
	sk.Schema = "invalid"
	if err := keys.ValidatePrivateKey(sk); err == nil {
		t.Fatalf("wrong-schema private-key error=%v", err)
	}
	sk.Schema = protocolid.NTRUKeySchema
	sk.PublicKeyID = ""
	if err := keys.ValidatePrivateKey(sk); err == nil {
		t.Fatal("accepted private key without public-key binding")
	}
}

func TestSaveSetupPreservesCanonicalBytes(t *testing.T) {
	params, public, private := testRetainedSetup(t)
	transactional := t.TempDir()
	transactionalPaths := []string{
		filepath.Join(transactional, "params.json"),
		filepath.Join(transactional, "public.json"),
		filepath.Join(transactional, "private.json"),
	}
	if err := SaveSetup(context.Background(), transactionalPaths[0], transactionalPaths[1], transactionalPaths[2], params, public, private); err != nil {
		t.Fatal(err)
	}
	want := make([][]byte, 3)
	want[0], _ = marshalParams(params)
	want[1], _ = marshalJSON(public)
	want[2], _ = marshalJSON(private)
	for index := range transactionalPaths {
		got, err := os.ReadFile(transactionalPaths[index])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want[index]) {
			t.Fatalf("transactional artifact %d changed canonical bytes", index)
		}
		wantMode := os.FileMode(0o644)
		if index == 2 {
			wantMode = 0o600
		}
		info, err := os.Stat(transactionalPaths[index])
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("transactional artifact %d mode=%#o want %#o", index, info.Mode().Perm(), wantMode)
		}
	}
}

func TestSaveSetupLeavesNoPartialPublication(t *testing.T) {
	params, public, private := testRetainedSetup(t)
	root := t.TempDir()
	paths := []string{
		filepath.Join(root, "a-params.json"),
		filepath.Join(root, "b-public.json"),
		filepath.Join(root, "c-private.json"),
	}
	if err := os.WriteFile(paths[2], []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSetup(context.Background(), paths[0], paths[1], paths[2], params, public, private); !errors.Is(err, artifactio.ErrExists) {
		t.Fatalf("conflicting setup error=%v want ErrExists", err)
	}
	for _, path := range paths[:2] {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed setup published %q: %v", path, err)
		}
	}
	occupied, err := os.ReadFile(paths[2])
	if err != nil || string(occupied) != "occupied" {
		t.Fatalf("failed setup changed existing destination: data=%q err=%v", occupied, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(paths[2]) {
		t.Fatalf("failed setup left unexpected entries: %v", entries)
	}

	badPublic := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: params.ParamsDigest, N: 2, Q: strconv.FormatUint(params.Q, 16), HCoeffs: make([]int64, 2),
	}
	if err := keys.BindPublicKey(badPublic); err != nil {
		t.Fatal(err)
	}
	badPrivate := testPrivateKey(badPublic)
	invalidRoot := t.TempDir()
	invalidPaths := []string{
		filepath.Join(invalidRoot, "params.json"),
		filepath.Join(invalidRoot, "public.json"),
		filepath.Join(invalidRoot, "private.json"),
	}
	if err := SaveSetup(context.Background(), invalidPaths[0], invalidPaths[1], invalidPaths[2], params, badPublic, badPrivate); err == nil {
		t.Fatal("SaveSetup accepted keys whose N did not match the bound parameters")
	}
	for _, path := range invalidPaths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid setup published %q: %v", path, err)
		}
	}

	cancelledRoot := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SaveSetup(
		ctx,
		filepath.Join(cancelledRoot, "params.json"),
		filepath.Join(cancelledRoot, "public.json"),
		filepath.Join(cancelledRoot, "private.json"),
		params, public, private,
	); !errors.Is(err, artifactio.ErrCancelled) {
		t.Fatalf("cancelled setup error=%v want ErrCancelled", err)
	}
	entries, err = os.ReadDir(cancelledRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cancelled setup left %d directory entries", len(entries))
	}
}

func testRetainedSetup(t *testing.T) (SystemParams, *keys.PublicKey, *keys.PrivateKey) {
	t.Helper()
	params, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	public := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: params.ParamsDigest, N: params.N, Q: strconv.FormatUint(params.Q, 16),
		HCoeffs: make([]int64, params.N),
	}
	if err := keys.BindPublicKey(public); err != nil {
		t.Fatal(err)
	}
	private := &keys.PrivateKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: params.ParamsDigest, PublicKeyID: public.KeyID,
		N: params.N, Q: public.Q,
		F: make([]int64, params.N), G: make([]int64, params.N),
		Fsmall: make([]int64, params.N), Gsmall: make([]int64, params.N),
	}
	return params, public, private
}

func testSignature(t *testing.T) *keys.Signature {
	t.Helper()
	pk := testPublicKey(t)
	sig := keys.NewSignature()
	sig.Params.N = pk.N
	sig.Params.Q = pk.Q
	sig.Params.ParamsDigest = pk.ParamsDigest
	sig.Hash.TCoeffs = []int64{1, -1}
	sig.PublicKey.KeyID = pk.KeyID
	sig.PublicKey.HCoeffs = append([]int64(nil), pk.HCoeffs...)
	sig.Signature.S0 = []int64{1, 0}
	sig.Signature.S1 = []int64{0, -1}
	sig.Signature.S2 = []int64{1, 1}
	sig.Signature.Norm.Passed = true
	sig.Signature.Norm.L2Est = 3
	sig.Signature.Norm.ResidualLinf = 1
	sig.Signature.TrialsUsed = 1
	sig.Signature.MaxTrials = 4
	if err := keys.BindSignature(sig); err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestSignatureRoundTripAndParameterBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signature.json")
	sig := testSignature(t)
	if err := saveSignatureForTest(path, sig); err != nil {
		t.Fatalf("save signature: %v", err)
	}
	got, err := loadSignatureForTest(path)
	if err != nil {
		t.Fatalf("load signature: %v", err)
	}
	if got.Schema != protocolid.NTRUSignatureSchema || got.SignatureID != sig.SignatureID || got.PublicKey.KeyID != sig.PublicKey.KeyID {
		t.Fatalf("lost signature identity: %+v", got)
	}
	got.Signature.Norm.L2Est++
	overwriteJSONForTest(t, path, got)
	if _, err := loadSignatureForTest(path); err == nil {
		t.Fatal("accepted signature metadata tampering under stale signature ID")
	}

	got = testSignature(t)
	got.Params.ParamsDigest = strings.Repeat("cd", 32)
	overwriteJSONForTest(t, path, got)
	if _, err := loadSignatureForTest(path); err == nil {
		t.Fatal("accepted signature params tampering under stale public-key ID")
	}
}

func TestSignatureRejectsWrongSchema(t *testing.T) {
	sig := testSignature(t)
	sig.Schema = "invalid"
	if err := keys.ValidateSignature(sig); err == nil {
		t.Fatalf("wrong-schema signature error=%v", err)
	}
}

func TestNTRUArtifactsRejectUnknownIdentityField(t *testing.T) {
	directory := t.TempDir()
	params, public, private := testRetainedSetup(t)
	paramsPath := filepath.Join(directory, "params.json")
	publicPath := filepath.Join(directory, "public.json")
	privatePath := filepath.Join(directory, "private.json")
	if err := SaveSetup(context.Background(), paramsPath, publicPath, privatePath, params, public, private); err != nil {
		t.Fatal(err)
	}
	signaturePath := filepath.Join(directory, "signature.json")
	if err := saveSignatureForTest(signaturePath, testSignature(t)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		path string
		load func(string) error
	}{
		{"public-key", publicPath, func(path string) error { _, err := LoadPublicKey(path); return err }},
		{"private-key", privatePath, func(path string) error { _, err := LoadPrivateKey(path); return err }},
		{"signature", signaturePath, func(path string) error { _, err := loadSignatureForTest(path); return err }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatal(err)
			}
			raw = []byte(strings.Replace(string(raw), "{", `{"unknown_field":2,`, 1))
			if err := os.WriteFile(test.path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := test.load(test.path); err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("unknown format field error=%v", err)
			}
		})
	}
}
