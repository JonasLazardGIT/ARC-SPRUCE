package workflow

import (
	"context"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestEngineListsFrozenProfiles(t *testing.T) {
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := engine.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 17 || profiles[0].ID != "bq96-32-size" || profiles[3].ID != "bq96-32-high-grinding" ||
		profiles[10].ID != "wf128-high-grinding" || profiles[16].ID != "bq128-128-speed" {
		t.Fatalf("profiles=%v", profiles)
	}
	for index, profile := range profiles {
		manifest := credential.Profiles()[index]
		manifestDigest, err := credential.ProfileManifestDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if profile.ID != manifest.ID || profile.ManifestDigest != manifestDigest ||
			profile.FieldProfileID != manifest.FieldProfileID ||
			profile.PRFProfile != manifest.PRFProfile || profile.RelationID != manifest.RelationID ||
			profile.LayoutID != manifest.LayoutID ||
			profile.CorrectnessLambdaBits != manifest.CorrectnessLambdaBits ||
			profile.PRFTagSpaceRequired != 2*manifest.CorrectnessLambdaBits ||
			!profile.PRFTagSpacePass {
			t.Fatalf("profile %s identity changed", profile.ID)
		}
	}
	profiles[0].ID = "mutated"
	again, err := engine.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if again[0].ID != credential.ProfileID("bq96-32-size") {
		t.Fatal("ListProfiles exposed mutable registry storage")
	}
}

func TestEveryWorkflowMethodHonorsPreCanceledContext(t *testing.T) {
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	profileID := credential.ProfileID("bq96-32-size")
	checks := []struct {
		name string
		run  func() error
	}{
		{"list", func() error { _, err := engine.ListProfiles(ctx); return err }},
		{"run", func() error { _, err := engine.RunProfile(ctx, RunProfileRequest{ProfileID: profileID}); return err }},
		{"setup-public", func() error { _, err := engine.SetupPublic(ctx, SetupPublicRequest{ProfileID: profileID}); return err }},
		{"setup-keys", func() error { _, err := engine.SetupKeys(ctx, SetupKeysRequest{ProfileID: profileID}); return err }},
		{"commit", func() error { _, err := engine.Commit(ctx, CommitRequest{ProfileID: profileID}); return err }},
		{"prove", func() error { _, err := engine.ProveIssuance(ctx, ProveRequest{ProfileID: profileID}); return err }},
		{"sign", func() error { _, err := engine.SignIssuance(ctx, SignRequest{ProfileID: profileID}); return err }},
		{"finalize", func() error {
			_, err := engine.FinalizeIssuance(ctx, FinalizeRequest{ProfileID: profileID})
			return err
		}},
		{"show", func() error { _, err := engine.CreatePresentation(ctx, ShowRequest{ProfileID: profileID}); return err }},
		{"verify", func() error {
			_, err := engine.VerifyPresentation(ctx, VerifyRequest{ProfileID: profileID})
			return err
		}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.run(); err == nil {
				t.Fatal("canceled call succeeded")
			}
		})
	}
}
