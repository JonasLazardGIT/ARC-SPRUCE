package workflow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func TestWorkspaceRejectsUnknownIdentityField(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	root := filepath.Join(t.TempDir(), "workspace")
	paths, err := prepareWorkspace(profile, root)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	invalid := map[string]any{
		"schema": workspaceSchema, "unknown_field": 2,
		"profile_id": profile.ID, "manifest_digest": manifestDigest,
	}
	encoded, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.Root, "metadata.json"), append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWorkspace(profile, paths.Root); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown workspace field error=%v", err)
	}
}

func TestWorkspaceRejectsMismatchedManifestDigest(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	root := filepath.Join(t.TempDir(), "workspace")
	paths, err := prepareWorkspace(profile, root)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := workspaceMetadata{
		Schema: workspaceSchema, ProfileID: profile.ID,
		ManifestDigest: strings.Repeat("0", len(manifestDigest)),
	}
	encoded, err := json.Marshal(mismatched)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.Root, "metadata.json"), append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWorkspace(profile, paths.Root); err == nil || !strings.Contains(err.Error(), "different profile or manifest") {
		t.Fatalf("mismatched-manifest workspace error=%v", err)
	}
}

func TestIssuanceArtifactsUseOneSchema(t *testing.T) {
	for _, kind := range []string{"holder secret", "issuance request", "issuance submission", "issuance response"} {
		if err := requireIssuanceArtifactIdentity(kind, protocolid.IssuanceSchema); err != nil {
			t.Fatalf("%s current schema: %v", kind, err)
		}
		if err := requireIssuanceArtifactIdentity(kind, "invalid"); err == nil {
			t.Fatalf("%s accepted an invalid schema", kind)
		}
	}
}

func TestIssuanceJSONRejectsUnknownIdentityField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact.json")
	data, err := json.Marshal(map[string]any{
		"schema": protocolid.IssuanceSchema, "unknown_field": 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	values := []any{
		&holderSecretFile{}, &commitRequestFile{}, &preSignSubmissionFile{}, &issueResponseFile{},
	}
	for _, value := range values {
		if err := readJSONFile(path, value); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("%T unknown-field error=%v", value, err)
		}
	}
}
