package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func validateProtocolBinding(binding protocolid.Binding) (credential.Profile, error) {
	if err := binding.Validate(); err != nil {
		return credential.Profile{}, err
	}
	profile, ok := credential.LookupProfile(credential.ProfileID(binding.ProfileID))
	if !ok {
		return credential.Profile{}, fmt.Errorf("PIOP: unknown profile %q", binding.ProfileID)
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return credential.Profile{}, fmt.Errorf("PIOP: digest profile manifest: %w", err)
	}
	if binding.ManifestDigest != manifestDigest {
		return credential.Profile{}, fmt.Errorf("PIOP: profile manifest digest mismatch")
	}
	if binding.Relation != profile.RelationID || binding.Layout != profile.LayoutID {
		return credential.Profile{}, fmt.Errorf("PIOP: relation/layout identity does not match profile %q", profile.ID)
	}
	return profile, nil
}

func (o proofConfig) protocolBinding() (protocolid.Binding, error) {
	binding := protocolid.Binding{
		ProfileID: string(o.ProfileID), ManifestDigest: o.ManifestDigest,
		Phase: o.Phase, Relation: o.RelationID, Layout: o.LayoutID,
	}
	_, err := validateProtocolBinding(binding)
	return binding, err
}

func (p *Proof) protocolBinding() (protocolid.Binding, error) {
	if p == nil {
		return protocolid.Binding{}, fmt.Errorf("PIOP: nil proof")
	}
	binding := protocolid.Binding{
		ProfileID: string(p.ProfileID), ManifestDigest: p.ManifestDigest,
		Phase: p.Phase, Relation: p.RelationID, Layout: p.LayoutID,
	}
	_, err := validateProtocolBinding(binding)
	return binding, err
}

const (
	retainedRingDegree = 1024
	retainedFSLambda   = 256
)

func profilePhaseParameters(profile credential.Profile, phase protocolid.Phase) (credential.PhaseParameters, error) {
	switch phase {
	case protocolid.PhaseIssuance:
		return profile.Issuance, nil
	case protocolid.PhaseShowing:
		return profile.Showing, nil
	default:
		return credential.PhaseParameters{}, fmt.Errorf("PIOP: unsupported credential phase %q", phase)
	}
}

// newProfileProofConfig derives every cryptographic option from one validated
// catalog profile and phase. It deliberately accepts no caller option bag.
func newProfileProofConfig(profile credential.Profile, phase protocolid.Phase) (proofConfig, error) {
	if err := credential.ValidateProfile(profile); err != nil {
		return proofConfig{}, fmt.Errorf("PIOP: invalid profile: %w", err)
	}
	parameters, err := profilePhaseParameters(profile, phase)
	if err != nil {
		return proofConfig{}, err
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return proofConfig{}, fmt.Errorf("PIOP: digest profile manifest: %w", err)
	}
	bound := proofConfig{
		ProfileID:                  profile.ID,
		ManifestDigest:             manifestDigest,
		Phase:                      phase,
		RelationID:                 profile.RelationID,
		LayoutID:                   profile.LayoutID,
		Rho:                        parameters.Rho,
		EllPrime:                   parameters.EllPrime,
		Ell:                        parameters.Ell,
		Eta:                        parameters.Eta,
		NLeaves:                    parameters.NLeaves,
		Theta:                      parameters.Theta,
		RingDegree:                 retainedRingDegree,
		Kappa:                      parameters.Kappa,
		DECSCollisionBits:          parameters.DECSCollisionBits,
		DECSHashBits:               parameters.DECSHashBits,
		DECSTapeBits:               parameters.DECSTapeBits,
		FSCollisionBits:            parameters.FSCollisionBits,
		FSOutputBits:               parameters.FSOutputBits,
		AggregateROQueryCapLog2:    parameters.AggregateROQueryCapLog2,
		AggregateROQueryCapLog2Set: parameters.AggregateROQueryCapLog2Set,
		SaltBits:                   parameters.SaltBits,
		NCols:                      parameters.NCols,
		LVCSNCols:                  parameters.LVCSNCols,
		Lambda:                     retainedFSLambda,
		SigShortnessEncoding:       parameters.SigShortnessEncoding,
		IntGenISISMSECompression:   parameters.CompressedRows,
		FixedTranscriptSize:        parameters.FixedTranscriptSize,
	}
	if _, err := bound.protocolBinding(); err != nil {
		return proofConfig{}, err
	}
	return bound, nil
}

func validateProfileDerivedOptions(opts proofConfig) error {
	profile, err := profileForOpts(opts)
	if err != nil {
		return err
	}
	want, err := newProfileProofConfig(profile, opts.Phase)
	if err != nil {
		return err
	}
	if opts.ProfileID != want.ProfileID ||
		opts.ManifestDigest != want.ManifestDigest || opts.Phase != want.Phase ||
		opts.RelationID != want.RelationID || opts.LayoutID != want.LayoutID ||
		opts.Rho != want.Rho || opts.EllPrime != want.EllPrime || opts.Ell != want.Ell ||
		opts.Eta != want.Eta || opts.NLeaves != want.NLeaves || opts.Theta != want.Theta ||
		opts.RingDegree != want.RingDegree || opts.Kappa != want.Kappa ||
		opts.DECSCollisionBits != want.DECSCollisionBits || opts.DECSHashBits != want.DECSHashBits ||
		opts.DECSTapeBits != want.DECSTapeBits || opts.FSCollisionBits != want.FSCollisionBits ||
		opts.FSOutputBits != want.FSOutputBits || opts.AggregateROQueryCapLog2 != want.AggregateROQueryCapLog2 ||
		opts.AggregateROQueryCapLog2Set != want.AggregateROQueryCapLog2Set || opts.SaltBits != want.SaltBits ||
		opts.NCols != want.NCols || opts.LVCSNCols != want.LVCSNCols || opts.Lambda != want.Lambda ||
		opts.SigShortnessEncoding != want.SigShortnessEncoding ||
		opts.IntGenISISMSECompression != want.IntGenISISMSECompression ||
		opts.FixedTranscriptSize != want.FixedTranscriptSize {
		return fmt.Errorf("PIOP: options do not match profile %q %s parameters", profile.ID, opts.Phase)
	}
	return nil
}
