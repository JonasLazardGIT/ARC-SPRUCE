package workflow

import (
	"fmt"
	"os"
	"strings"

	"arc-spruce.invalid/artifact/credential"
)

func requireAvailableOutputs(paths ...string) error {
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("output path is required")
		}
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing output %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

type profileListEntry struct {
	credential.Profile
	ManifestDigest        string `json:"manifest_digest"`
	IssuanceProofMaxBytes int    `json:"issuance_proof_max_bytes"`
	ShowingProofMaxBytes  int    `json:"showing_proof_max_bytes"`
	PresentationMaxBytes  int    `json:"presentation_max_bytes"`
}

func profileListEntries() ([]profileListEntry, error) {
	profiles := credential.Profiles()
	entries := make([]profileListEntry, 0, len(profiles))
	for _, profile := range profiles {
		maxima := profile.SizeMaxima
		if maxima.IssuanceProofBytes <= 0 || maxima.ShowingProofBytes <= 0 || maxima.PresentationBytes <= maxima.ShowingProofBytes {
			return nil, fmt.Errorf("profile %q has invalid reviewed deterministic size maxima", profile.ID)
		}
		manifestDigest, err := credential.ProfileManifestDigest(profile)
		if err != nil {
			return nil, fmt.Errorf("digest profile %q manifest: %w", profile.ID, err)
		}
		entries = append(entries, profileListEntry{
			Profile: profile, ManifestDigest: manifestDigest,
			IssuanceProofMaxBytes: maxima.IssuanceProofBytes,
			ShowingProofMaxBytes:  maxima.ShowingProofBytes,
			PresentationMaxBytes:  maxima.PresentationBytes,
		})
	}
	return entries, nil
}
