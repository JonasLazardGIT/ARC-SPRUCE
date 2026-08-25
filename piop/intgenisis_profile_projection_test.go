package piop

import (
	"math"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func TestRetainedCatalogUsesProductionProjectionAndSoundness(t *testing.T) {
	projector := NewIntGenISISSizeProjector()
	for _, profile := range credential.Profiles() {
		phases := []struct {
			name        string
			phase       IntGenISISPhase
			parameters  credential.PhaseParameters
			maximum     int
			logicalRows int
		}{
			{"issuance", IntGenISISPhaseIssuance, profile.Issuance, profile.SizeMaxima.IssuanceProofBytes, 48},
			{"showing", IntGenISISPhaseShowing, profile.Showing, profile.SizeMaxima.ShowingProofBytes, 486},
		}
		for _, test := range phases {
			t.Run(string(profile.ID)+"/"+test.name, func(t *testing.T) {
				projection, err := projector.ProjectPhaseMaximum(test.phase, test.parameters)
				if err != nil {
					t.Fatal(err)
				}
				if projection.ProofMaximumBytes != test.maximum {
					t.Fatalf("proof maximum=%d want %d", projection.ProofMaximumBytes, test.maximum)
				}
				if projection.Geometry.LogicalRows != test.logicalRows {
					t.Fatalf("logical rows=%d want %d", projection.Geometry.LogicalRows, test.logicalRows)
				}
				if projection.Geometry.DQ != 319 || projection.Geometry.DDECS != test.parameters.LVCSNCols+test.parameters.Ell-1 {
					t.Fatalf("unexpected projected geometry: %+v", projection.Geometry)
				}
				phaseID := protocolid.PhaseIssuance
				if test.phase == IntGenISISPhaseShowing {
					phaseID = protocolid.PhaseShowing
				}
				config, err := newProfileProofConfig(profile, phaseID)
				if err != nil {
					t.Fatal(err)
				}
				q := uint64(credential.IntGenISISSharedModulusQ)
				runtime, err := computeSoundnessBudget(
					config, q, math.Pow(float64(q), float64(test.parameters.Theta)),
					test.parameters.FSCollisionBits, test.parameters.DECSHashBits, test.parameters.DECSTapeBits,
					IntGenISISRelationDegreeBounds().DQ, test.parameters.NCols, test.parameters.LVCSNCols,
					test.parameters.Ell, test.parameters.EllPrime, test.parameters.Eta, test.parameters.NLeaves,
					projection.Geometry.LogicalRows,
				)
				if err != nil {
					t.Fatal(err)
				}
				if err := validateProtocolSoundnessBudget(config, runtime); err != nil {
					t.Fatalf("runtime gate: %v", err)
				}
			})
		}
		presentation, err := projector.ProjectPresentationMaximum(profile.SizeMaxima.ShowingProofBytes, profile.PRFProfile)
		if err != nil {
			t.Fatalf("%s presentation: %v", profile.ID, err)
		}
		if presentation != profile.SizeMaxima.PresentationBytes {
			t.Fatalf("%s presentation maximum=%d want %d", profile.ID, presentation, profile.SizeMaxima.PresentationBytes)
		}
	}
}

func TestProjectionRejectsNoncanonicalDomainAndRelationGeometry(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	projector := NewIntGenISISSizeProjector()
	bad := profile.Issuance
	bad.NLeaves = bad.LVCSNCols + 2*bad.Ell - 1
	if _, err := projector.ProjectPhaseMaximum(IntGenISISPhaseIssuance, bad); err == nil {
		t.Fatal("accepted domain smaller than L+2ell")
	}
	bad = profile.Issuance
	bad.EllPrime = 2
	if _, err := projector.ProjectPhaseMaximum(IntGenISISPhaseIssuance, bad); err == nil {
		t.Fatal("accepted noncanonical PIOP opening count")
	}
}
