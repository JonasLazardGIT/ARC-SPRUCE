package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/prf"
)

func profileForOpts(opts proofConfig) (credential.Profile, error) {
	binding, err := opts.protocolBinding()
	if err != nil {
		return credential.Profile{}, err
	}
	return validateProtocolBinding(binding)
}

// loadProfilePRFParams resolves only the immutable embedded constants selected
// by the validated profile. Filesystem paths are deliberately not part of the
// proof configuration: an operational path must never select relation data.
func loadProfilePRFParams(profile credential.Profile) (*prf.Params, error) {
	profileID := prf.EmbeddedProfileID(profile.PRFProfile)
	params, _, err := prf.LoadEmbeddedParams(profileID)
	if err != nil {
		return nil, fmt.Errorf("load profile-bound PRF params %q: %w", profile.PRFProfile, err)
	}
	digest, err := prf.EmbeddedParamsFileDigest(profileID)
	if err != nil {
		return nil, fmt.Errorf("digest profile-bound PRF params %q: %w", profile.PRFProfile, err)
	}
	if digest != profile.PRFParamsDigest {
		return nil, fmt.Errorf("embedded PRF params do not match profile %q", profile.ID)
	}
	wantTag, ok := credential.IntGenISISPRFProfileTagElements(profile.PRFProfile)
	if !ok || params.Q != credential.IntGenISISSharedModulusQ || params.LenTag != wantTag {
		return nil, fmt.Errorf("PRF profile %q does not match profile %q", profile.PRFProfile, profile.ID)
	}
	return params, nil
}

func loadPRFParamsForOpts(opts proofConfig) (*prf.Params, error) {
	profile, err := profileForOpts(opts)
	if err != nil {
		return nil, err
	}
	return loadProfilePRFParams(profile)
}
