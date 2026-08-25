package workflow

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/issuance"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/signverify"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func holderFinalize(holderSecretPath, commitRequestPath, responsePath, statePath, ntruParamsPath, verifierKeyPath string) error {
	var secretProbe holderSecretFile
	if err := readJSONFile(holderSecretPath, &secretProbe); err != nil {
		return fmt.Errorf("read holder secret: %w", err)
	}
	if err := requireIssuanceArtifactIdentity("holder secret", secretProbe.Schema); err != nil {
		return err
	}
	if err := validatePersistedProofParameters("holder secret", secretProbe.PackedNCols, secretProbe.LVCSNCols, secretProbe.NLeaves, secretProbe.Omega, secretProbe.ProofParameters); err != nil {
		return err
	}
	rtProbe, err := loadIssuanceRuntime(secretProbe.CredentialPublicPath, secretProbe.PRFParamsPath)
	if err != nil {
		return err
	}
	if err := validatePersistedOmega("holder secret", secretProbe.Omega, rtProbe.omega); err != nil {
		return err
	}
	return holderFinalizeIntGenISIS(rtProbe, secretProbe, commitRequestPath, responsePath, statePath, ntruParamsPath, verifierKeyPath)
}

func holderFinalizeIntGenISIS(rt *issuanceRuntime, secret holderSecretFile, commitRequestPath, responsePath, statePath, ntruParamsPath, verifierKeyPath string) error {
	var req commitRequestFile
	if err := readJSONFile(commitRequestPath, &req); err != nil {
		return fmt.Errorf("read commit request: %w", err)
	}
	var resp issueResponseFile
	if err := readJSONFile(responsePath, &resp); err != nil {
		return fmt.Errorf("read issue response: %w", err)
	}
	if err := requireIssuanceArtifactIdentity("issuance request", req.Schema); err != nil {
		return err
	}
	if err := requireIssuanceArtifactIdentity("issuance response", resp.Schema); err != nil {
		return err
	}
	if resp.Schema != req.Schema || secret.Schema != req.Schema {
		return fmt.Errorf("issuance artifact schemas disagree: secret=%q request=%q response=%q", secret.Schema, req.Schema, resp.Schema)
	}
	if err := validatePersistedProofParameters("issuance request", req.PackedNCols, req.LVCSNCols, req.NLeaves, req.Omega, req.ProofParameters); err != nil {
		return err
	}
	if err := validateMatchingProofParameters("holder secret", secret.ProofParameters, "issuance request", req.ProofParameters); err != nil {
		return err
	}
	if err := validatePersistedOmega("issuance request", req.Omega, rt.omega); err != nil {
		return err
	}
	if err := validateCenteredInt64RowsExact("commit_request.com", req.Com, int(rt.ringQ.N), rt.ringQ.Modulus[0]); err != nil {
		return err
	}
	if req.CredentialPublicPath != secret.CredentialPublicPath {
		return fmt.Errorf("issuance request credential_public_path does not match holder secret")
	}
	if resp.CredentialPublicPath != secret.CredentialPublicPath {
		return fmt.Errorf("issuance response credential_public_path does not match holder secret")
	}
	profile, ok := credential.LookupProfile(rt.public.ProfileID)
	if !ok {
		return fmt.Errorf("unknown bound IntGenISIS profile %q", rt.public.ProfileID)
	}
	ntruParams, err := loadRetainedNTRUParams(
		ntruParamsPath,
		int(rt.ringQ.N),
		rt.ringQ.Modulus[0],
		profile,
	)
	if err != nil {
		return err
	}
	inputs, err := intGenISISInputsFromSecret(rt.ringQ, secret)
	if err != nil {
		return err
	}
	com, err := issuance.PrepareIntGenISISCommit(rt.params, inputs)
	if err != nil {
		return fmt.Errorf("prepare IntGenISIS commit during finalize: %w", err)
	}
	if !polyRowsEqual(polyVecToInt64(rt.ringQ, com, true), req.Com) {
		return fmt.Errorf("holder-derived IntGenISIS commitment does not match commit request")
	}
	B, err := loadBAsNTT(rt.ringQ, rt.public)
	if err != nil {
		return err
	}
	data, err := signatureHashDataFromIssueResponse(rt.ringQ, resp, rt.public.EllMuSig, rt.public.EllX0, rt.public.EllX1)
	if err != nil {
		return fmt.Errorf("validate bounded issuer hash inputs: %w", err)
	}
	target, err := issuance.ComputeIntGenISISTarget(rt.ringQ, B, com, data)
	if err != nil {
		return fmt.Errorf("recompute IntGenISIS target: %w", err)
	}
	if err := issuance.VerifyIntGenISISTargetRelation(rt.ringQ, B, com, data, target); err != nil {
		return fmt.Errorf("verify IntGenISIS target relation: %w", err)
	}
	if verifierKeyPath == "" {
		return fmt.Errorf("missing trusted IntGenISIS verifier-key path")
	}
	verifierKey, err := credential.LoadIntGenISISVerifierKey(verifierKeyPath)
	if err != nil {
		return fmt.Errorf("load trusted IntGenISIS verifier key: %w", err)
	}
	if err := verifierKey.ValidateAgainst(rt.public); err != nil {
		return fmt.Errorf("validate trusted IntGenISIS verifier key: %w", err)
	}
	if !polyRowsEqual(resp.NTRUPublic, verifierKey.NTRUPublic) {
		return fmt.Errorf("issuer response NTRU public row does not match trusted verifier key")
	}
	if err := signverify.VerifyCredentialPreimage(ntruParams, resp.NTRUPublic[0], resp.SigS1, resp.SigS2, target.TCoeff); err != nil {
		return fmt.Errorf("verify IntGenISIS signature response: %w", err)
	}
	if verifierKey.SignatureBound != int64(ntruParams.Beta) {
		return fmt.Errorf("trusted verifier-key signature_bound=%d does not match NTRU beta=%d", verifierKey.SignatureBound, ntruParams.Beta)
	}
	profileParameters, err := rt.opts.Parameters()
	if err != nil {
		return err
	}
	state := credential.IntGenISISState{
		Schema:               protocolid.CredentialStateSchema,
		ProfileID:            rt.public.ProfileID,
		PrimitiveProfileID:   rt.public.PrimitiveProfileID,
		PRFProfile:           rt.public.PRFProfile,
		TranscriptMode:       rt.public.TranscriptMode,
		ManifestDigest:       rt.public.ManifestDigest,
		RelationID:           rt.public.RelationID,
		LayoutID:             rt.public.LayoutID,
		M:                    polyVecToInt64(rt.ringQ, inputs.M, false),
		MAttr:                polyVecToInt64(rt.ringQ, inputs.MAttr, false),
		K:                    polyVecToInt64(rt.ringQ, inputs.K, false),
		S:                    polyVecToInt64(rt.ringQ, inputs.S, false),
		E:                    polyVecToInt64(rt.ringQ, inputs.E, false),
		MuSig:                append([][]int64(nil), resp.MuSig...),
		X0:                   append([][]int64(nil), resp.X0...),
		X1:                   append([][]int64(nil), resp.X1...),
		SigS1:                append([]int64(nil), resp.SigS1...),
		SigS2:                append([]int64(nil), resp.SigS2...),
		RingDegree:           int(rt.ringQ.N),
		PackedNCols:          profileParameters.NCols,
		CredentialPublicPath: secret.CredentialPublicPath,
		HashRelation:         rt.public.HashRelation,
		BPath:                rt.public.BPath,
		PRFParamsPath:        secret.PRFParamsPath,
		NTRUPublic:           append([][]int64(nil), resp.NTRUPublic...),
		SignatureBound:       int64(ntruParams.Beta),
	}
	ctx := credential.IntGenISISStateCodecContext{
		Public:           rt.public,
		VerifierKey:      verifierKey,
		PublicParamsPath: secret.CredentialPublicPath,
	}
	if err := credential.SaveIntGenISISState(statePath, state, ctx); err != nil {
		return fmt.Errorf("save canonical IntGenISIS credential state: %w", err)
	}
	return nil
}

func signatureHashDataFromIssueResponse(ringQ *ring.Ring, resp issueResponseFile, ellMuSig, ellX0, ellX1 int) (issuance.SignatureHashData, error) {
	if ringQ == nil {
		return issuance.SignatureHashData{}, fmt.Errorf("nil ring")
	}
	if ellMuSig != 1 || ellX0 <= 0 || ellX1 != 1 {
		return issuance.SignatureHashData{}, fmt.Errorf("unsupported bounded hash dimensions mu_sig=%d x0=%d x1=%d", ellMuSig, ellX0, ellX1)
	}
	for _, group := range []struct {
		name string
		rows [][]int64
		want int
	}{
		{name: "mu_sig", rows: resp.MuSig, want: ellMuSig},
		{name: "x0", rows: resp.X0, want: ellX0},
		{name: "x1", rows: resp.X1, want: ellX1},
	} {
		if len(group.rows) != group.want {
			return issuance.SignatureHashData{}, fmt.Errorf("%s rows=%d want %d", group.name, len(group.rows), group.want)
		}
		if err := validateInt64RowsExact(group.name, group.rows, int(ringQ.N)); err != nil {
			return issuance.SignatureHashData{}, err
		}
		for i := range group.rows {
			for j, value := range group.rows[i] {
				if value < -credential.IntGenISISHashInputBound || value > credential.IntGenISISHashInputBound {
					return issuance.SignatureHashData{}, fmt.Errorf("%s[%d][%d]=%d outside ternary domain {-1,0,1}", group.name, i, j, value)
				}
			}
		}
	}
	data := issuance.SignatureHashData{
		MuSig: polysFromInt64(ringQ, resp.MuSig),
		X0:    polysFromInt64(ringQ, resp.X0),
		X1:    polysFromInt64(ringQ, resp.X1),
	}
	if err := issuance.ValidateSignatureHashData(ringQ, data, ellMuSig, ellX0); err != nil {
		return issuance.SignatureHashData{}, err
	}
	return data, nil
}

func loadRetainedNTRUParams(paramsPath string, ringDegree int, modulus uint64, profile credential.Profile) (ntruartifact.SystemParams, error) {
	if paramsPath == "" {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU parameter path is required")
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return ntruartifact.SystemParams{}, fmt.Errorf("derive retained profile manifest: %w", err)
	}
	expected, err := ntruartifact.NewProfileBoundSystemParams(ringDegree, modulus, profile.NTRUBeta, string(profile.ID), manifestDigest)
	if err != nil {
		return ntruartifact.SystemParams{}, fmt.Errorf("derive retained NTRU parameter identity: %w", err)
	}
	params, err := ntruartifact.LoadParams(paramsPath)
	if err != nil {
		return ntruartifact.SystemParams{}, fmt.Errorf("load NTRU params %s: %w", paramsPath, err)
	}
	if params.N != expected.N {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU params %s N=%d want retained N=%d", paramsPath, params.N, expected.N)
	}
	if params.Q != expected.Q {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU params %s q=%d want retained q=%d", paramsPath, params.Q, expected.Q)
	}
	if params.Beta != expected.Beta {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU params %s beta=%d want retained beta=%d", paramsPath, params.Beta, expected.Beta)
	}
	if params.ParamsDigest != expected.ParamsDigest {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU params %s digest=%s want retained digest=%s", paramsPath, params.ParamsDigest, expected.ParamsDigest)
	}
	if err := ntruartifact.ValidateProfileBinding(params, string(profile.ID), manifestDigest); err != nil {
		return ntruartifact.SystemParams{}, fmt.Errorf("NTRU params %s: %w", paramsPath, err)
	}
	return params, nil
}
