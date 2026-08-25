package workflow

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/piop"
)

func TestFrozenProfileMaximaMatchExactProjector(t *testing.T) {
	projector := piop.NewIntGenISISSizeProjector()
	for _, profile := range credential.Profiles() {
		issuanceProjection, err := projector.ProjectPhaseMaximum(piop.IntGenISISPhaseIssuance, profile.Issuance)
		if err != nil {
			t.Fatalf("%s issuance: %v", profile.ID, err)
		}
		if profile.Showing.SigShortnessEncoding != credential.IntGenISISShortnessEncoding5 {
			t.Fatalf("%s has unsupported showing encoding %q", profile.ID, profile.Showing.SigShortnessEncoding)
		}
		showingProjection, err := projector.ProjectPhaseMaximum(piop.IntGenISISPhaseShowing, profile.Showing)
		if err != nil {
			t.Fatalf("%s showing: %v", profile.ID, err)
		}
		presentation, err := projector.ProjectPresentationMaximum(showingProjection.ProofMaximumBytes, profile.PRFProfile)
		if err != nil {
			t.Fatalf("%s presentation: %v", profile.ID, err)
		}
		got := credential.ProfileSizeMaxima{
			IssuanceProofBytes: issuanceProjection.ProofMaximumBytes,
			ShowingProofBytes:  showingProjection.ProofMaximumBytes,
			PresentationBytes:  presentation,
		}
		if got != profile.SizeMaxima {
			t.Fatalf("%s projected maxima=%+v frozen=%+v", profile.ID, got, profile.SizeMaxima)
		}
	}
}
