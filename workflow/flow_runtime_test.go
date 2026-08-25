package workflow

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestLoadProfilePRFParamsUsesOnlyBoundEmbeddedProfile(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing test profile")
	}
	params, digest, err := loadProfilePRFParams(profile, profile.PRFParamsPath)
	if err != nil {
		t.Fatal(err)
	}
	if params.LenTag != 10 || digest != profile.PRFParamsDigest {
		t.Fatalf("embedded PRF binding tag/digest=%d/%s", params.LenTag, digest)
	}
	for _, path := range []string{"", "prf/prf_params_tag13.json", "/tmp/unbound-prf-params.json"} {
		if _, _, err := loadProfilePRFParams(profile, path); err == nil {
			t.Fatalf("accepted unbound PRF parameter path %q", path)
		}
	}
}
