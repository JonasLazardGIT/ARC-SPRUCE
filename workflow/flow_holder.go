package workflow

import (
	"context"
	"fmt"
	"io"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/internal/sampling"
	"arc-spruce.invalid/artifact/issuance"
	"arc-spruce.invalid/artifact/piop"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func holderCommit(ctx context.Context, publicPath, prfPath, holderSecretPath, commitRequestPath string, random io.Reader) error {
	rt, err := loadIssuanceRuntime(publicPath, prfPath)
	if err != nil {
		return err
	}
	profile, ok := credential.LookupIntGenISISProfile(rt.public.PrimitiveProfileID)
	if !ok {
		return fmt.Errorf("unsupported IntGenISIS primitive profile %q", rt.public.PrimitiveProfileID)
	}
	if random == nil {
		return fmt.Errorf("missing holder commitment entropy")
	}
	layout, err := credential.DefaultSemanticMessageLayout(profile, rt.prfParams.LenKey)
	if err != nil {
		return err
	}
	key := make([]int64, len(layout.Key))
	for i := range key {
		key[i], err = sampling.CenteredInt64(random, layout.Bound)
		if err != nil {
			return fmt.Errorf("sample semantic PRF key trit %d: %w", i, err)
		}
	}
	attrs := credential.ZeroSemanticAttributes(layout)
	for i := range attrs {
		attrs[i], err = sampling.CenteredInt64(random, layout.Bound)
		if err != nil {
			return fmt.Errorf("sample semantic payload trit %d: %w", i, err)
		}
	}
	semantic, err := credential.EncodeSemanticMessage(layout, attrs, key)
	if err != nil {
		return fmt.Errorf("encode IntGenISIS semantic message: %w", err)
	}
	M := polysFromInt64(rt.ringQ, semantic.M)[0]
	MAttr := polysFromInt64(rt.ringQ, semantic.MAttr)[0]
	K := polysFromInt64(rt.ringQ, semantic.K)[0]
	s, e, err := issuance.SampleIntGenISISCommitmentRandomness(rt.params, random)
	if err != nil {
		return fmt.Errorf("sample IntGenISIS commitment randomness: %w", err)
	}
	inputs := issuance.IntGenISISInputs{
		M:     []*ring.Poly{M},
		MAttr: []*ring.Poly{MAttr},
		K:     []*ring.Poly{K},
		S:     s,
		E:     e,
	}
	com, err := issuance.PrepareIntGenISISCommit(rt.params, inputs)
	if err != nil {
		return fmt.Errorf("prepare IntGenISIS commit: %w", err)
	}
	profileParameters, err := rt.opts.Parameters()
	if err != nil {
		return err
	}
	proofParameters, err := persistedProofParametersFromConfig(rt.opts)
	if err != nil {
		return err
	}
	secret := holderSecretFile{
		Schema:               protocolid.IssuanceSchema,
		CredentialPublicPath: publicPath,
		PRFParamsPath:        prfPath,
		PackedNCols:          profileParameters.NCols,
		LVCSNCols:            profileParameters.LVCSNCols,
		NLeaves:              profileParameters.NLeaves,
		ProofParameters:      proofParameters,
		Omega:                append([]uint64(nil), rt.omega...),
		IntGenISIS: &intGenISISHolderWitnessSpec{
			M:     polyVecToInt64(rt.ringQ, inputs.M, false),
			MAttr: polyVecToInt64(rt.ringQ, inputs.MAttr, false),
			K:     polyVecToInt64(rt.ringQ, inputs.K, false),
			S:     polyVecToInt64(rt.ringQ, inputs.S, false),
			E:     polyVecToInt64(rt.ringQ, inputs.E, false),
		},
	}
	request := commitRequestFile{
		Schema:               protocolid.IssuanceSchema,
		CredentialPublicPath: publicPath,
		PackedNCols:          profileParameters.NCols,
		LVCSNCols:            profileParameters.LVCSNCols,
		NLeaves:              profileParameters.NLeaves,
		ProofParameters:      proofParameters,
		Omega:                append([]uint64(nil), rt.omega...),
		Com:                  polyVecToInt64(rt.ringQ, com, true),
	}
	if err := publishJSONFiles(ctx, []jsonOutput{
		{Label: "IntGenISIS holder secret", Path: holderSecretPath, Value: secret, Perm: 0o600},
		{Label: "IntGenISIS commit request", Path: commitRequestPath, Value: request, Perm: 0o644},
	}); err != nil {
		return fmt.Errorf("publish IntGenISIS holder commitment: %w", err)
	}
	return nil
}

type proofExecutionStats struct {
	PaperBytes     int
	Counters       [4]uint64
	ObservedFSBits [4]int
	FSOutputBits   int
}

func holderProveWithPreparedContext(holderSecretPath, submissionPath string, phase *piop.PhaseRecorder, execution piop.ExecutionPolicy, random io.Reader) (proofExecutionStats, error) {
	var secret holderSecretFile
	if err := readJSONFile(holderSecretPath, &secret); err != nil {
		return proofExecutionStats{}, artifactFailure(fmt.Errorf("read holder secret: %w", err))
	}
	if err := requireIssuanceArtifactIdentity("holder secret", secret.Schema); err != nil {
		return proofExecutionStats{}, artifactFailure(err)
	}
	if err := validatePersistedProofParameters("holder secret", secret.PackedNCols, secret.LVCSNCols, secret.NLeaves, secret.Omega, secret.ProofParameters); err != nil {
		return proofExecutionStats{}, artifactFailure(err)
	}
	rt, err := loadIssuanceRuntime(secret.CredentialPublicPath, secret.PRFParamsPath)
	if err != nil {
		return proofExecutionStats{}, artifactFailure(err)
	}
	if err := validatePersistedOmega("holder secret", secret.Omega, rt.omega); err != nil {
		return proofExecutionStats{}, artifactFailure(err)
	}
	if err := execution.Validate(); err != nil {
		return proofExecutionStats{}, err
	}
	rt.opts, err = rt.opts.WithExecution(piop.ProofExecution{
		Recorder: phase,
		Policy:   execution,
		Entropy:  random,
	})
	if err != nil {
		return proofExecutionStats{}, err
	}
	return holderProveIntGenISIS(rt, secret, submissionPath)
}

func holderProveIntGenISIS(rt *issuanceRuntime, secret holderSecretFile, submissionPath string) (proofExecutionStats, error) {
	inputs, err := intGenISISInputsFromSecret(rt.ringQ, secret)
	if err != nil {
		return proofExecutionStats{}, err
	}
	com, err := issuance.PrepareIntGenISISCommit(rt.params, inputs)
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("prepare IntGenISIS commit: %w", err)
	}
	cm, as, err := intGenISISCommitmentMatricesNTT(rt.ringQ, rt.public)
	if err != nil {
		return proofExecutionStats{}, err
	}
	profileBinding, err := rt.public.TranscriptBinding()
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("resolve issuance transcript binding: %w", err)
	}
	statement := piop.IssuanceStatement{
		Commitment: com, MessageMatrix: cm, RandomnessMatrix: as,
		CommitmentBound: rt.public.CommitmentBound, HashInputBound: rt.public.HashInputBound,
		X0Length: rt.public.EllX0, RingDegree: int(rt.ringQ.N),
		HashRelation: rt.public.HashRelation, ProfileBinding: profileBinding,
	}
	started := time.Now()
	prepared, err := piop.PrepareIssuanceProofContext(statement, rt.opts)
	recorder := rt.opts.Recorder()
	if recorder != nil {
		recorder.RecordDuration("issuance.context_prepare", time.Since(started))
	}
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("prepare canonical IntGenISIS pre-sign context: %w", err)
	}
	var proveStart time.Time
	if recorder != nil {
		proveStart = time.Now()
	}
	proof, err := piop.BuildIntGenISISPreSign(rt.ringQ, statement, piop.IssuanceWitness{
		Message: inputs.M, Attributes: inputs.MAttr, PRFKey: inputs.K,
		Randomness: inputs.S, Error: inputs.E,
	}, rt.opts)
	if recorder != nil {
		recorder.RecordDuration("issuance.prove_total", time.Since(proveStart))
	}
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("prove IntGenISIS pre-sign: %w", err)
	}
	out := preSignSubmissionFile{
		Schema:               secret.Schema,
		CredentialPublicPath: secret.CredentialPublicPath,
	}
	out.CanonicalProof, err = piop.MarshalCanonicalProofPrepared(proof, prepared, recorder)
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("encode canonical IntGenISIS pre-sign proof: %w", err)
	}
	report, err := piop.SummarizeProof(proof, rt.opts, rt.ringQ)
	if err != nil {
		return proofExecutionStats{}, fmt.Errorf("summarize IntGenISIS pre-sign proof: %w", err)
	}
	if err := writeJSONFile(submissionPath, out, 0o644); err != nil {
		return proofExecutionStats{}, fmt.Errorf("write IntGenISIS submission: %w", err)
	}
	return proofExecutionStats{
		PaperBytes: report.PaperTranscriptBytes, Counters: proof.Ctr,
		ObservedFSBits: report.ObservedFSDigestBits, FSOutputBits: report.FSOutputBits,
	}, nil
}
