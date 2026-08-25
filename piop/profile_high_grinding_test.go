package piop

import (
	"math"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func TestHighGrindingProfileSoundnessLedgers(t *testing.T) {
	type expected struct {
		profileID credential.ProfileID
		issuance  [4]float64
		showing   [4]float64
	}
	want := []expected{
		{
			profileID: credential.ProfileID("bq96-32-high-grinding"),
			issuance:  [4]float64{128.886173904499, 128.742620754, 128.425208140, 128.005649803642},
			showing:   [4]float64{128.846747357, 128.742620754, 128.425208140, 128.005661491},
		},
		{
			profileID: credential.ProfileID("wf128-high-grinding"),
			issuance:  [4]float64{128.915110161414, 128.742620754, 128.425208140, 128.000003865201},
			showing:   [4]float64{128.882067713, 128.742620754, 128.425208140, 128.000010412},
		},
	}
	for _, expected := range want {
		profile, ok := credential.LookupProfile(expected.profileID)
		if !ok {
			t.Fatalf("missing retained profile %s", expected.profileID)
		}
		for _, phase := range []struct {
			id         protocolid.Phase
			parameters credential.PhaseParameters
			bits       [4]float64
		}{
			{protocolid.PhaseIssuance, profile.Issuance, expected.issuance},
			{protocolid.PhaseShowing, profile.Showing, expected.showing},
		} {
			config, err := newProfileProofConfig(profile, phase.id)
			if err != nil {
				t.Fatalf("%s %s config: %v", profile.ID, phase.id, err)
			}
			dQ := IntGenISISRelationDegreeBounds().DQ
			q := uint64(credential.IntGenISISSharedModulusQ)
			budget, err := computeSoundnessBudget(
				config, q, math.Pow(float64(q), float64(phase.parameters.Theta)),
				phase.parameters.FSCollisionBits, phase.parameters.DECSHashBits, phase.parameters.DECSTapeBits,
				dQ, phase.parameters.NCols, phase.parameters.LVCSNCols, phase.parameters.Ell,
				phase.parameters.EllPrime, phase.parameters.Eta, phase.parameters.NLeaves, 1,
			)
			if err != nil {
				t.Fatalf("%s %s soundness: %v", profile.ID, phase.id, err)
			}
			if err := validateProtocolSoundnessBudget(config, budget); err != nil {
				t.Fatalf("%s %s gate: %v", profile.ID, phase.id, err)
			}
			for branch := range phase.bits {
				if math.Abs(budget.NativeAlgebraicBits[branch]-phase.bits[branch]) > 1e-8 {
					t.Fatalf("%s %s branch %d bits=%.12f want=%.12f", profile.ID, phase.id, branch+1, budget.NativeAlgebraicBits[branch], phase.bits[branch])
				}
			}
		}
	}
}
