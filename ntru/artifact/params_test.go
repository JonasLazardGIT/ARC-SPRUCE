package artifact

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

func TestSystemParamsRoundTripAndDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "params.json")
	want, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	if want.ParamsDigest != "d5432779bcc6b36757a5647f293b9429030d4b1c7956bff88ae547e6b06f69d4" {
		t.Fatalf("canonical params digest=%s", want.ParamsDigest)
	}
	wantDisk := systemParamsDisk{
		Schema: want.Schema, ParamsDigest: want.ParamsDigest,
		N: want.N, Q: want.Q, K: 20, Beta: want.Beta, Bound: want.Beta,
	}
	wantBytes, err := json.MarshalIndent(wantDisk, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	wantBytes = append(wantBytes, '\n')
	if err := os.WriteFile(path, wantBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("serialized params bytes changed\ngot:  %q\nwant: %q", gotBytes, wantBytes)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("params mode=%#o want 0644", info.Mode().Perm())
	}
	got, err := LoadParams(path)
	if err != nil {
		t.Fatalf("LoadParams: %v", err)
	}
	if got != want {
		t.Fatalf("round trip=%+v want %+v", got, want)
	}
}

func TestEmbeddedDefaultParams(t *testing.T) {
	got, err := LoadDefaultParams()
	if err != nil {
		t.Fatal(err)
	}
	want, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("embedded params=%+v want %+v", got, want)
	}
}

func TestSystemParamsRejectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "params.json")
	p, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	disk := systemParamsDisk{
		Schema:       p.Schema,
		ParamsDigest: p.ParamsDigest,
		N:            p.N,
		Q:            p.Q,
		K:            20,
		Beta:         p.Beta + 1,
		Bound:        p.Beta + 1,
	}
	raw, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadParams(path); err == nil {
		t.Fatal("LoadParams accepted beta tampering under a stale digest")
	}
}

func TestSystemParamsRejectsMissingIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsupported.json")
	raw := []byte(`{"n":1024,"q":1017857,"k":20,"beta":6142,"bound":6142}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadParams(path); err == nil {
		t.Fatal("LoadParams silently upgraded an unsupported params artifact")
	}
}

func TestSystemParamsAPIsRejectUnboundIdentity(t *testing.T) {
	unbound := SystemParams{N: 1024, Q: 1017857, Beta: 6142}
	if _, err := canonicalParamsDigest(unbound); err == nil {
		t.Fatal("canonicalParamsDigest silently supplied a missing identity")
	}
	if _, err := marshalParams(unbound); err == nil {
		t.Fatal("marshalParams silently supplied a missing identity")
	}

	wrongSchema := unbound
	wrongSchema.Schema = "invalid"
	if _, err := canonicalParamsDigest(wrongSchema); err == nil || !strings.Contains(err.Error(), protocolid.NTRUParametersSchema) {
		t.Fatalf("wrong-schema NTRU parameters error=%v", err)
	}
}

func TestSystemParamsRejectsUnknownIdentityField(t *testing.T) {
	p, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	disk := systemParamsDisk{Schema: p.Schema, ParamsDigest: p.ParamsDigest, N: p.N, Q: p.Q, K: 20, Beta: p.Beta, Bound: p.Beta}
	raw, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "{", `{"unknown_field":2,`, 1))
	path := filepath.Join(t.TempDir(), "unknown-field.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadParams(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown format field error=%v", err)
	}
}

func TestSystemParamsRejectsRedundantFieldMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "params.json")
	p, err := NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	disk := systemParamsDisk{
		Schema:       p.Schema,
		ParamsDigest: p.ParamsDigest,
		N:            p.N,
		Q:            p.Q,
		K:            19,
		Beta:         p.Beta,
		Bound:        p.Beta,
	}
	raw, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadParams(path); err == nil {
		t.Fatal("LoadParams accepted an inconsistent k field")
	}
}
