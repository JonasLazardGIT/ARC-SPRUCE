package workflow

import (
	"context"
	"fmt"
	"io"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/issuance"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
	"arc-spruce.invalid/artifact/ntru/signverify"
	"arc-spruce.invalid/artifact/piop"
)

func issuerVerifySign(ctx context.Context, commitRequestPath, submissionPath, responsePath string, ntruPaths signverify.SignPaths, verifierKeyOut string, execution piop.ExecutionPolicy, random io.Reader, verificationDuration, messageSigningDuration *time.Duration) error {
	if responsePath == "" || ntruPaths.SignaturePath == "" || verifierKeyOut == "" {
		return fmt.Errorf("issuer response, NTRU signature, and verifier-key outputs are required")
	}
	var req commitRequestFile
	if err := readJSONFile(commitRequestPath, &req); err != nil {
		return artifactFailure(fmt.Errorf("read commit request: %w", err))
	}
	if err := requireIssuanceArtifactIdentity("issuance request", req.Schema); err != nil {
		return artifactFailure(err)
	}
	if err := validatePersistedProofParameters("issuance request", req.PackedNCols, req.LVCSNCols, req.NLeaves, req.Omega, req.ProofParameters); err != nil {
		return artifactFailure(err)
	}
	var submission preSignSubmissionFile
	if err := readJSONFile(submissionPath, &submission); err != nil {
		return artifactFailure(fmt.Errorf("read submission: %w", err))
	}
	if err := requireIssuanceArtifactIdentity("issuance submission", submission.Schema); err != nil {
		return artifactFailure(err)
	}
	if submission.Schema != req.Schema {
		return fmt.Errorf("issuance submission schema %q does not match request %q", submission.Schema, req.Schema)
	}
	if submission.CredentialPublicPath != req.CredentialPublicPath {
		return fmt.Errorf("issuance request and submission public-parameter paths differ")
	}
	if err := validatePreSignSubmissionEncoding(submission); err != nil {
		return artifactFailure(err)
	}
	prfPath := ""
	public, err := credential.LoadPublicParams(req.CredentialPublicPath)
	if err != nil {
		return artifactFailure(err)
	}
	profile, ok := credential.LookupProfile(public.ProfileID)
	if !ok {
		return fmt.Errorf("unknown bound IntGenISIS profile %q", public.ProfileID)
	}
	prfPath = profile.PRFParamsPath
	rt, err := loadIssuanceRuntime(req.CredentialPublicPath, prfPath)
	if err != nil {
		return artifactFailure(err)
	}
	rt.opts, err = rt.opts.WithExecution(piop.ProofExecution{Policy: execution})
	if err != nil {
		return fmt.Errorf("configure issuance verification execution: %w", err)
	}
	if err := validatePersistedOmega("issuance request", req.Omega, rt.omega); err != nil {
		return artifactFailure(err)
	}
	return issuerVerifySignIntGenISIS(ctx, rt, req, submission, responsePath, ntruPaths, verifierKeyOut, random, verificationDuration, messageSigningDuration)
}

func issuerVerifySignIntGenISIS(ctx context.Context, rt *issuanceRuntime, req commitRequestFile, submission preSignSubmissionFile, responsePath string, ntruPaths signverify.SignPaths, verifierKeyOut string, random io.Reader, verificationDuration, messageSigningDuration *time.Duration) error {
	if random == nil {
		return fmt.Errorf("missing issuer entropy")
	}
	profile, ok := credential.LookupProfile(rt.public.ProfileID)
	if !ok {
		return fmt.Errorf("unknown bound IntGenISIS profile %q", rt.public.ProfileID)
	}
	ntruParams, err := loadRetainedNTRUParams(
		ntruPaths.ParamsPath,
		int(rt.ringQ.N),
		rt.ringQ.Modulus[0],
		profile,
	)
	if err != nil {
		return artifactFailure(err)
	}
	if err := validateCenteredInt64RowsExact("commit_request.com", req.Com, int(rt.ringQ.N), rt.ringQ.Modulus[0]); err != nil {
		return err
	}
	com := polyVecFromInt64(rt.ringQ, req.Com, true)
	cm, as, err := intGenISISCommitmentMatricesNTT(rt.ringQ, rt.public)
	if err != nil {
		return err
	}
	profileBinding, err := rt.public.TranscriptBinding()
	if err != nil {
		return fmt.Errorf("resolve issuance transcript binding: %w", err)
	}
	statement := piop.IssuanceStatement{
		Commitment: com, MessageMatrix: cm, RandomnessMatrix: as,
		CommitmentBound: rt.public.CommitmentBound, HashInputBound: rt.public.HashInputBound,
		X0Length: rt.public.EllX0, RingDegree: int(rt.ringQ.N),
		HashRelation: rt.public.HashRelation, ProfileBinding: profileBinding,
	}
	prepared, err := piop.PrepareIssuanceProofContext(statement, rt.opts)
	if err != nil {
		return fmt.Errorf("prepare canonical pre-sign verifier context: %w", err)
	}
	proof, err := preSignSubmissionProof(submission, rt.opts, prepared)
	if err != nil {
		return artifactFailure(err)
	}
	verifyStarted := time.Now()
	verified, err := piop.VerifyIntGenISISPreSign(statement, proof, rt.opts)
	if verificationDuration != nil {
		*verificationDuration = time.Since(verifyStarted)
	}
	if err != nil {
		return verificationFailure(fmt.Errorf("verify IntGenISIS pre-sign: %w", err))
	}
	if !verified {
		return verificationFailure(fmt.Errorf("verify IntGenISIS pre-sign returned ok=false"))
	}
	B, err := loadBAsNTT(rt.ringQ, rt.public)
	if err != nil {
		return artifactFailure(err)
	}
	data, err := issuance.SampleSignatureHashData(rt.ringQ, B, rt.public.EllMuSig, rt.public.EllX0, random)
	if err != nil {
		return fmt.Errorf("sample IntGenISIS signature hash data: %w", err)
	}
	target, err := issuance.ComputeIntGenISISTarget(rt.ringQ, B, com, data)
	if err != nil {
		return fmt.Errorf("compute IntGenISIS target: %w", err)
	}
	if err := issuance.VerifyIntGenISISTargetRelation(rt.ringQ, B, com, data, target); err != nil {
		return fmt.Errorf("verify computed IntGenISIS target relation: %w", err)
	}
	signing, err := loadNTRUSigningContext(ntruPaths, ntruParams)
	if err != nil {
		return artifactFailure(err)
	}
	sig, err := signing.signAndVerify(target.TCoeff, random, messageSigningDuration)
	if err != nil {
		return fmt.Errorf("sign IntGenISIS target: %w", err)
	}
	ntruPub := signing.public
	resp := issueResponseFile{
		Schema:               req.Schema,
		CredentialPublicPath: req.CredentialPublicPath,
		MuSig:                polyVecToInt64(rt.ringQ, data.MuSig, false),
		X0:                   polyVecToInt64(rt.ringQ, data.X0, false),
		X1:                   polyVecToInt64(rt.ringQ, data.X1, false),
		SigS1:                append([]int64(nil), sig.Signature.S1...),
		SigS2:                append([]int64(nil), sig.Signature.S2...),
		NTRUPublic:           [][]int64{append([]int64(nil), ntruPub.HCoeffs...)},
	}
	digest, err := credential.PublicParamsDigest(rt.public)
	if err != nil {
		return fmt.Errorf("digest IntGenISIS public params: %w", err)
	}
	key := credential.IntGenISISVerifierKey{
		Schema:             protocolid.VerifierKeySchema,
		ProfileID:          rt.public.ProfileID,
		PrimitiveProfileID: rt.public.PrimitiveProfileID,
		ManifestDigest:     rt.public.ManifestDigest,
		RelationID:         rt.public.RelationID,
		LayoutID:           rt.public.LayoutID,
		RingDegree:         int(rt.ringQ.N),
		PublicParamsDigest: digest,
		NTRUPublic:         [][]int64{append([]int64(nil), ntruPub.HCoeffs...)},
		SignatureBound:     int64(signing.params.Beta),
	}
	return publishIssuerOutputs(ctx, responsePath, ntruPaths.SignaturePath, verifierKeyOut, resp, sig, key)
}

func publishIssuerOutputs(ctx context.Context, responsePath, signaturePath, verifierKeyPath string, response issueResponseFile, signature *keys.Signature, verifierKey credential.IntGenISISVerifierKey) error {
	responseData, err := marshalJSONFile(response)
	if err != nil {
		return fmt.Errorf("marshal IntGenISIS issuer response: %w", err)
	}
	signatureData, err := ntruartifact.MarshalSignature(signature)
	if err != nil {
		return fmt.Errorf("marshal NTRU signature: %w", err)
	}
	verifierKeyData, err := credential.MarshalIntGenISISVerifierKey(verifierKey)
	if err != nil {
		return fmt.Errorf("marshal IntGenISIS verifier key: %w", err)
	}
	batch, err := artifactio.NewCreateBatch(ctx, []artifactio.File{
		{Path: responsePath, Data: responseData, Perm: 0o644},
		{Path: signaturePath, Data: signatureData, Perm: 0o644},
		{Path: verifierKeyPath, Data: verifierKeyData, Perm: 0o644},
	})
	if err != nil {
		return fmt.Errorf("stage issuer outputs: %w", err)
	}
	defer batch.Abort() //nolint:errcheck
	if err := batch.Commit(); err != nil {
		return fmt.Errorf("publish issuer outputs: %w", err)
	}
	return nil
}
