package workflow

import (
	"fmt"

	"arc-spruce.invalid/artifact/commitment"
	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/issuance"
	"arc-spruce.invalid/artifact/piop"
	"arc-spruce.invalid/artifact/prf"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func loadIssuanceRuntime(publicPath, prfPath string) (*issuanceRuntime, error) {
	public, err := credential.LoadPublicParams(publicPath)
	if err != nil {
		return nil, err
	}
	ringQ, err := credential.LoadRingWithDegree(public.RingDegree)
	if err != nil {
		return nil, fmt.Errorf("load ring: %w", err)
	}
	if public.RingDegree > 0 && public.RingDegree != int(ringQ.N) {
		return nil, fmt.Errorf("public params ring_degree=%d incompatible with selected ring_degree=%d", public.RingDegree, ringQ.N)
	}
	if err := credential.ValidateHashRelation(public.HashRelation); err != nil {
		return nil, err
	}
	params, err := public.ToIssuanceParams(ringQ)
	if err != nil {
		return nil, err
	}
	profile, ok := credential.LookupProfile(public.ProfileID)
	if !ok {
		return nil, fmt.Errorf("unknown bound IntGenISIS profile %q", public.ProfileID)
	}
	if err := public.ValidateProfile(profile); err != nil {
		return nil, err
	}
	prfParams, _, err := loadProfilePRFParams(profile, prfPath)
	if err != nil {
		return nil, fmt.Errorf("load prf params: %w", err)
	}
	if public.PRFProfile != "" {
		wantTag, ok := credential.IntGenISISPRFProfileTagElements(public.PRFProfile)
		if !ok {
			return nil, fmt.Errorf("unknown bound PRF profile %q", public.PRFProfile)
		}
		if prfParams.LenTag != wantTag {
			return nil, fmt.Errorf("loaded PRF tag elements=%d do not match bound profile %s (%d)", prfParams.LenTag, public.PRFProfile, wantTag)
		}
	}
	opts, err := piop.NewIssuanceProfileConfig(profile)
	if err != nil {
		return nil, err
	}
	options, err := opts.Parameters()
	if err != nil {
		return nil, err
	}
	if options.RingDegree != int(ringQ.N) {
		return nil, fmt.Errorf("profile ring degree=%d want runtime degree=%d", options.RingDegree, ringQ.N)
	}
	if err := validateBoundIssuanceOptions(opts, profile, int(ringQ.N)); err != nil {
		return nil, err
	}
	omega, err := deriveOmegaForIssuanceConfig(ringQ, opts)
	if err != nil {
		return nil, fmt.Errorf("derive omega: %w", err)
	}
	return &issuanceRuntime{
		ringQ:      ringQ,
		publicPath: publicPath,
		public:     public,
		params:     params,
		prfPath:    prfPath,
		prfParams:  prfParams,
		opts:       opts,
		omega:      omega,
	}, nil
}

func loadProfilePRFParams(profile credential.Profile, path string) (*prf.Params, string, error) {
	if path != profile.PRFParamsPath {
		return nil, "", fmt.Errorf("PRF parameter binding %q does not match profile %s", path, profile.ID)
	}
	profileID := prf.EmbeddedProfileID(profile.PRFProfile)
	params, _, err := prf.LoadEmbeddedParams(profileID)
	if err != nil {
		return nil, "", err
	}
	digest, err := prf.EmbeddedParamsFileDigest(profileID)
	if err != nil {
		return nil, "", err
	}
	if digest != profile.PRFParamsDigest {
		return nil, "", fmt.Errorf("PRF parameter digest does not match profile %s", profile.ID)
	}
	wantTag, ok := credential.IntGenISISPRFProfileTagElements(profile.PRFProfile)
	if !ok || params.Q != credential.IntGenISISSharedModulusQ || params.LenTag != wantTag {
		return nil, "", fmt.Errorf("PRF parameters do not match profile %s", profile.ID)
	}
	return params, digest, nil
}

func validateBoundIssuanceOptions(actual piop.ProfileConfig, profile credential.Profile, ringDegree int) error {
	expected, err := piop.NewIssuanceProfileConfig(profile)
	if err != nil {
		return err
	}
	expectedParameters, err := expected.Parameters()
	if err != nil {
		return err
	}
	if expectedParameters.RingDegree != ringDegree {
		return fmt.Errorf("profile ring degree=%d want runtime degree=%d", expectedParameters.RingDegree, ringDegree)
	}
	want, err := persistedProofParametersFromConfig(expected)
	if err != nil {
		return err
	}
	got, err := persistedProofParametersFromConfig(actual)
	if err != nil {
		return err
	}
	if *got != *want {
		return fmt.Errorf("executed issuance options do not match bound profile manifest: actual=%+v required=%+v", got, want)
	}
	return nil
}

func intGenISISInputsFromSecret(ringQ *ring.Ring, secret holderSecretFile) (issuance.IntGenISISInputs, error) {
	if secret.IntGenISIS == nil {
		return issuance.IntGenISISInputs{}, fmt.Errorf("holder secret missing IntGenISIS witness")
	}
	spec := secret.IntGenISIS
	if err := validateInt64RowsExact("intgenisis.M", spec.M, int(ringQ.N)); err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	if err := validateInt64RowsExact("intgenisis.m", spec.MAttr, int(ringQ.N)); err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	if err := validateInt64RowsExact("intgenisis.k", spec.K, int(ringQ.N)); err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	if err := validateInt64RowsExact("intgenisis.s", spec.S, int(ringQ.N)); err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	if err := validateInt64RowsExact("intgenisis.e", spec.E, int(ringQ.N)); err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	profile, ok := credential.LookupIntGenISISProfileByRingDegree(int(ringQ.N))
	if !ok {
		return issuance.IntGenISISInputs{}, fmt.Errorf("IntGenISIS semantic message does not support ring_degree=%d", ringQ.N)
	}
	layout, err := credential.DefaultSemanticMessageLayout(profile, 8)
	if err != nil {
		return issuance.IntGenISISInputs{}, err
	}
	if err := credential.ValidateSemanticMessage(layout, credential.SemanticMessage{M: spec.M, MAttr: spec.MAttr, K: spec.K}); err != nil {
		return issuance.IntGenISISInputs{}, fmt.Errorf("semantic message: %w", err)
	}
	return issuance.IntGenISISInputs{
		M:     polysFromInt64(ringQ, spec.M),
		MAttr: polysFromInt64(ringQ, spec.MAttr),
		K:     polysFromInt64(ringQ, spec.K),
		S:     polysFromInt64(ringQ, spec.S),
		E:     polysFromInt64(ringQ, spec.E),
	}, nil
}

func intGenISISCommitmentMatricesNTT(ringQ *ring.Ring, public credential.PublicParams) ([][]*ring.Poly, [][]*ring.Poly, error) {
	cm, err := commitment.MatrixFromCoeff(ringQ, public.CM)
	if err != nil {
		return nil, nil, fmt.Errorf("lift C_M: %w", err)
	}
	as, err := commitment.MatrixFromCoeff(ringQ, public.AS)
	if err != nil {
		return nil, nil, fmt.Errorf("lift A_s: %w", err)
	}
	return cm, as, nil
}

func deriveOmegaForIssuanceConfig(ringQ *ring.Ring, opts piop.ProfileConfig) ([]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	parameters, err := opts.Parameters()
	if err != nil {
		return nil, err
	}
	ncols := parameters.NCols
	if ncols <= 0 || ncols > ringQ.N {
		return nil, fmt.Errorf("invalid ncols=%d", ncols)
	}
	lvcsNCols := parameters.LVCSNCols
	if lvcsNCols < ncols {
		return nil, fmt.Errorf("invalid lvcs ncols=%d < witness ncols=%d", lvcsNCols, ncols)
	}
	omegaWitness, err := piop.DeriveWitnessOmega(opts, ringQ.Modulus[0])
	if err != nil {
		return nil, err
	}
	if len(omegaWitness) < ncols {
		return nil, fmt.Errorf("derived omega len=%d < witness ncols=%d", len(omegaWitness), ncols)
	}
	return append([]uint64(nil), omegaWitness[:ncols]...), nil
}
