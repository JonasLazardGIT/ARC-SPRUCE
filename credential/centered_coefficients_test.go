package credential

import (
	"strings"
	"testing"
)

func TestNTRUPublicCenteredCoefficientBoundaries(t *testing.T) {
	_, _, validKey, validState, _ := testRetainedArtifacts(t, ProfileID("bq96-32-size"))
	half := int64(IntGenISISSharedModulusQ / 2)
	tests := []struct {
		name    string
		value   int64
		wantErr bool
	}{
		{name: "negative boundary", value: -half},
		{name: "positive boundary", value: half},
		{name: "below negative boundary", value: -half - 1, wantErr: true},
		{name: "above positive boundary", value: half + 1, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key := validKey
			key.NTRUPublic = cloneInt64Rows(validKey.NTRUPublic)
			key.NTRUPublic[0][0] = test.value
			assertCenteredArtifactValidation(t, "verifier key", test.wantErr, key.validate())

			state := validState
			state.NTRUPublic = cloneInt64Rows(validState.NTRUPublic)
			state.NTRUPublic[0][0] = test.value
			assertCenteredArtifactValidation(t, "credential state", test.wantErr, state.validate())
		})
	}
}

func assertCenteredArtifactValidation(t *testing.T, artifact string, wantErr bool, err error) {
	t.Helper()
	if !wantErr {
		if err != nil {
			t.Fatalf("%s rejected canonical centered coefficient: %v", artifact, err)
		}
		return
	}
	if err == nil {
		t.Fatalf("%s accepted noncanonical centered coefficient", artifact)
	}
	if !strings.Contains(err.Error(), "outside canonical centered interval") {
		t.Fatalf("%s error=%q, want centered-interval rejection", artifact, err)
	}
}
