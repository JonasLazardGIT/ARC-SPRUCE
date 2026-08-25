package workflow

import (
	"fmt"
	"io"
	"time"

	"arc-spruce.invalid/artifact/commitment"
	"arc-spruce.invalid/artifact/credential"
	bbtran "arc-spruce.invalid/artifact/internal/bbtran"
	"arc-spruce.invalid/artifact/piop"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type presentationCreationConfig struct {
	StatePath        string
	PublicParamsPath string
	VerifierKeyPath  string
	Nonce            uint8
	HolderUsageState string
	Profile          credential.Profile
	PresentationOut  string
	ExecutionPolicy  piop.ExecutionPolicy
	Entropy          io.Reader
	Recorder         *piop.PhaseRecorder
}

type presentationVerificationConfig struct {
	PublicParamsPath  string
	VerifierKeyPath   string
	Profile           credential.Profile
	PresentationPath  string
	VerifierStatePath string
	ExecutionPolicy   piop.ExecutionPolicy
	CoreVerification  *time.Duration
}

type presentationStats struct {
	CanonicalProofBytes        int
	CanonicalPresentationBytes int
	PaperTranscriptBytes       int
	FSCounters                 [4]uint64
	ObservedFSBits             [4]int
	FSOutputBits               int
	Proving                    time.Duration
	Verification               time.Duration
	Prepare                    time.Duration
	ProofBuild                 time.Duration
	CanonicalEncode            time.Duration
	CanonicalDecode            time.Duration
	CanonicalVerification      time.Duration
}

func createShowingArtifact(cfg presentationCreationConfig) (presentationStats, error) {
	fail := func(err error) (presentationStats, error) { return presentationStats{}, err }
	if uint32(cfg.Nonce) >= credential.IntGenISISNonceSpaceSize {
		return fail(fmt.Errorf("IntGenISIS presentation nonce=%d outside [0,%d)", cfg.Nonce, credential.IntGenISISNonceSpaceSize))
	}
	if cfg.HolderUsageState == "" {
		return fail(fmt.Errorf("IntGenISIS presentation creation requires holder usage state"))
	}
	if cfg.VerifierKeyPath == "" {
		return fail(fmt.Errorf("IntGenISIS presentation creation requires a verifier key"))
	}
	if cfg.PresentationOut == "" {
		return fail(fmt.Errorf("IntGenISIS presentation creation requires an output path"))
	}
	publicParams, err := credential.LoadPublicParams(cfg.PublicParamsPath)
	if err != nil {
		return fail(artifactFailure(fmt.Errorf("load trusted IntGenISIS public params for state: %w", err)))
	}
	if err := publicParams.ValidateProfile(cfg.Profile); err != nil {
		return fail(artifactFailure(err))
	}
	verifierKey, err := credential.LoadIntGenISISVerifierKey(cfg.VerifierKeyPath)
	if err != nil {
		return fail(artifactFailure(fmt.Errorf("load trusted IntGenISIS verifier key for state: %w", err)))
	}
	st, err := credential.LoadIntGenISISState(cfg.StatePath, credential.IntGenISISStateCodecContext{
		Public:           publicParams,
		VerifierKey:      verifierKey,
		PublicParamsPath: cfg.PublicParamsPath,
	})
	if err != nil {
		return fail(artifactFailure(fmt.Errorf("load canonical IntGenISIS credential state: %w", err)))
	}
	if err := st.ValidateProfile(publicParams, cfg.Profile); err != nil {
		return fail(artifactFailure(err))
	}
	profile, ok := credential.LookupIntGenISISProfile(st.PrimitiveProfileID)
	if !ok {
		return fail(fmt.Errorf("unsupported IntGenISIS primitive profile %q", st.PrimitiveProfileID))
	}
	if profile.Name != cfg.Profile.PrimitiveProfileID {
		return fail(fmt.Errorf("credential state relation=%q does not match profile %s relation=%q", profile.Name, cfg.Profile.ID, cfg.Profile.PrimitiveProfileID))
	}
	ringQ, err := credential.LoadRingWithDegree(st.RingDegree)
	if err != nil {
		return fail(fmt.Errorf("load ring: %w", err))
	}
	params, actualPRFParamsDigest, err := loadPRFParamsFromIntGenISISState(st)
	if err != nil {
		return fail(fmt.Errorf("load prf params: %w", err))
	}
	if actualPRFParamsDigest != cfg.Profile.PRFParamsDigest {
		return fail(fmt.Errorf("loaded PRF parameter digest does not match bound profile %s", cfg.Profile.PRFProfile))
	}
	wantTag, ok := credential.IntGenISISPRFProfileTagElements(cfg.Profile.PRFProfile)
	if !ok || params.LenTag != wantTag {
		return fail(fmt.Errorf("loaded PRF tag elements=%d do not match bound profile %s (%d)", params.LenTag, cfg.Profile.PRFProfile, wantTag))
	}
	opts, err := intGenISISShowingOpts(st.RingDegree, cfg.Profile)
	if err != nil {
		return fail(err)
	}
	opts, err = opts.WithExecution(piop.ProofExecution{Policy: cfg.ExecutionPolicy, Entropy: cfg.Entropy, Recorder: cfg.Recorder})
	if err != nil {
		return fail(err)
	}
	profileParameters, err := opts.Parameters()
	if err != nil {
		return fail(err)
	}
	if profileParameters.NCols < params.LenKey {
		return fail(fmt.Errorf("ncols=%d is too small for IntGenISIS PRF key width %d", profileParameters.NCols, params.LenKey))
	}
	if params.LenNonce != credential.IntGenISISFixedZeroLaneCount+credential.IntGenISISNonceLaneCount {
		return fail(fmt.Errorf("PRF trailing-state width=%d want %d fixed zero lanes plus one nonce", params.LenNonce, credential.IntGenISISFixedZeroLaneCount+credential.IntGenISISNonceLaneCount))
	}
	if err := st.ValidateAgainst(publicParams, verifierKey); err != nil {
		return fail(fmt.Errorf("credential/verifier binding: %w", err))
	}
	B, err := loadBAsNTT(ringQ, publicParams)
	if err != nil {
		return fail(err)
	}
	wit, err := buildIntGenISISWitnessFromState(ringQ, st, B, profileParameters.NCols)
	if err != nil {
		return fail(err)
	}
	A, err := buildIntGenISISSignatureMatrixFromRows(ringQ, st.NTRUPublic)
	if err != nil {
		return fail(err)
	}
	cm, err := commitment.MatrixFromCoeff(ringQ, publicParams.CM)
	if err != nil {
		return fail(fmt.Errorf("lift C_M: %w", err))
	}
	as, err := commitment.MatrixFromCoeff(ringQ, publicParams.AS)
	if err != nil {
		return fail(fmt.Errorf("lift A_s: %w", err))
	}
	profileBinding, err := publicParams.TranscriptBinding()
	if err != nil {
		return fail(fmt.Errorf("resolve showing transcript binding: %w", err))
	}
	layout, err := credential.DefaultSemanticMessageLayout(profile, params.LenKey)
	if err != nil {
		return fail(err)
	}
	keyScalars, err := credential.PRFKeyFromSemanticMessage(layout, st.M)
	if err != nil {
		return fail(fmt.Errorf("extract IntGenISIS PRF key: %w", err))
	}
	key := make([]prf.Elem, len(keyScalars))
	for i, v := range keyScalars {
		key[i] = intGenISISFieldElemFromSigned(v, ringQ.Modulus[0])
	}
	var proof *piop.Proof
	var statement piop.ShowingStatement
	var prepared *piop.IntGenISISShowingPreparedContext
	var prepareErr error
	var provingDuration, verificationDuration time.Duration
	var prepareDuration, proofBuildDuration time.Duration
	var canonicalEncodeDuration, canonicalDecodeDuration, canonicalVerificationDuration time.Duration
	proveShowing := func(nonce uint8) ([]int64, error) {
		wit.Nonce = uint64(nonce)
		for i := range wit.NonceBits {
			wit.NonceBits[i] = uint64(nonce>>i) & 1
		}
		tag, err := prf.TagNonce(key, prf.Elem(nonce), params)
		if err != nil {
			return nil, fmt.Errorf("compute IntGenISIS tag: %w", err)
		}
		tagScalars := elemsToCanonicalScalars(tag)
		statement = piop.ShowingStatement{
			SignatureMatrix: A, HashMatrix: B, MessageMatrix: cm, RandomnessMatrix: as,
			Tag:             tagScalars,
			CommitmentBound: publicParams.CommitmentBound, HashInputBound: publicParams.HashInputBound,
			X0Length: publicParams.EllX0, SignatureBound: st.SignatureBound,
			RingDegree: int(ringQ.N), HashRelation: publicParams.HashRelation, ProfileBinding: profileBinding,
		}
		started := time.Now()
		prepared, prepareErr = piop.PrepareIntGenISISShowingContext(statement, opts)
		prepareDuration = time.Since(started)
		if prepareErr != nil {
			return nil, internalFailure(fmt.Errorf("prepare IntGenISIS showing: %w", prepareErr))
		}
		proofStarted := time.Now()
		proof, err = piop.BuildIntGenISISShowingCombinedPrepared(statement, wit, opts, prepared)
		proofBuildDuration = time.Since(proofStarted)
		provingDuration = time.Since(started)
		if err != nil {
			return nil, internalFailure(fmt.Errorf("build IntGenISIS showing: %w", err))
		}
		started = time.Now()
		verified, verifyErr := piop.VerifyIntGenISISShowingPrepared(statement, proof, opts, prepared)
		verificationDuration = time.Since(started)
		if verifyErr != nil || !verified {
			return nil, verificationFailure(fmt.Errorf("verify IntGenISIS showing failed: ok=%v err=%v", verified, verifyErr))
		}
		return tagScalars, nil
	}
	{
		stateCtx := credential.IntGenISISStateCodecContext{Public: publicParams, VerifierKey: verifierKey, PublicParamsPath: cfg.PublicParamsPath}
		var canonicalProof []byte
		presentation, createErr := credential.CreatePresentation(publicParams, verifierKey, st, stateCtx, cfg.Nonce, cfg.HolderUsageState, func(nonce uint8) ([]int64, []byte, error) {
			tagScalars, proveErr := proveShowing(nonce)
			if proveErr != nil {
				return nil, nil, proveErr
			}
			codec, codecErr := piop.PrepareShowingProofContext(statement, opts)
			if codecErr != nil {
				return nil, nil, fmt.Errorf("prepare canonical IntGenISIS proof codec: %w", codecErr)
			}
			encodeStarted := time.Now()
			canonicalProof, proveErr = piop.MarshalCanonicalProofPrepared(proof, codec, opts.Recorder())
			canonicalEncodeDuration = time.Since(encodeStarted)
			if proveErr != nil {
				return nil, nil, fmt.Errorf("marshal canonical IntGenISIS proof: %w", proveErr)
			}
			decodeStarted := time.Now()
			reconstructed, decodeErr := piop.UnmarshalCanonicalProofPrepared(canonicalProof, codec, opts.Recorder())
			canonicalDecodeDuration = time.Since(decodeStarted)
			if decodeErr != nil {
				return nil, nil, fmt.Errorf("reconstruct canonical IntGenISIS proof: %w", decodeErr)
			}
			canonicalVerifyStarted := time.Now()
			verified, verifyErr := piop.VerifyIntGenISISShowingPrepared(statement, reconstructed, opts, prepared)
			canonicalVerificationDuration = time.Since(canonicalVerifyStarted)
			if verifyErr != nil || !verified {
				return nil, nil, fmt.Errorf("verify reconstructed canonical IntGenISIS proof failed: ok=%v err=%v", verified, verifyErr)
			}
			proof = reconstructed
			return tagScalars, canonicalProof, nil
		})
		if createErr != nil {
			return fail(rateLimitFailure(createErr))
		}
		presentationParams, paramsErr := credential.IntGenISISPresentationCodecParametersFor(publicParams, verifierKey)
		if paramsErr != nil {
			return fail(paramsErr)
		}
		wire, marshalErr := credential.MarshalIntGenISISPresentation(presentation, presentationParams)
		if marshalErr != nil {
			return fail(marshalErr)
		}
		if err := credential.SaveIntGenISISPresentation(cfg.PresentationOut, presentation, presentationParams); err != nil {
			return fail(fmt.Errorf("save canonical IntGenISIS presentation: %w", err))
		}
		report, reportErr := piop.SummarizeProof(proof, opts, ringQ)
		if reportErr != nil {
			return fail(fmt.Errorf("build presentation proof report: %w", reportErr))
		}
		return presentationStats{
			CanonicalProofBytes:        len(canonicalProof),
			CanonicalPresentationBytes: len(wire),
			PaperTranscriptBytes:       report.PaperTranscriptBytes,
			FSCounters:                 proof.Ctr,
			ObservedFSBits:             report.ObservedFSDigestBits,
			FSOutputBits:               report.FSOutputBits,
			Proving:                    provingDuration,
			Verification:               verificationDuration,
			Prepare:                    prepareDuration,
			ProofBuild:                 proofBuildDuration,
			CanonicalEncode:            canonicalEncodeDuration,
			CanonicalDecode:            canonicalDecodeDuration,
			CanonicalVerification:      canonicalVerificationDuration,
		}, nil
	}
}

func verifyShowingArtifact(cfg presentationVerificationConfig) error {
	if cfg.PublicParamsPath == "" {
		return fmt.Errorf("IntGenISIS presentation verification requires public parameters")
	}
	if cfg.VerifierKeyPath == "" {
		return fmt.Errorf("IntGenISIS presentation verification requires a verifier key")
	}
	if cfg.VerifierStatePath == "" {
		return fmt.Errorf("rate-limited IntGenISIS presentation verification requires verifier state")
	}
	publicParams, err := credential.LoadPublicParams(cfg.PublicParamsPath)
	if err != nil {
		return artifactFailure(fmt.Errorf("load IntGenISIS public params: %w", err))
	}
	if err := publicParams.ValidateProfile(cfg.Profile); err != nil {
		return artifactFailure(err)
	}
	verifierKey, err := credential.LoadIntGenISISVerifierKey(cfg.VerifierKeyPath)
	if err != nil {
		return artifactFailure(err)
	}
	if verifierKey.PublicParamsDigest == "" {
		return fmt.Errorf("verifier key missing public params digest")
	}
	digest, err := credential.PublicParamsDigest(publicParams)
	if err != nil {
		return fmt.Errorf("digest IntGenISIS public params: %w", err)
	}
	if verifierKey.PublicParamsDigest != digest {
		return fmt.Errorf("verifier key public params digest mismatch")
	}
	if err := verifierKey.ValidateAgainst(publicParams); err != nil {
		return fmt.Errorf("verifier key profile binding mismatch: %w", err)
	}
	ringQ, err := credential.LoadRingWithDegree(publicParams.RingDegree)
	if err != nil {
		return fmt.Errorf("load ring: %w", err)
	}
	opts, err := intGenISISShowingOpts(publicParams.RingDegree, cfg.Profile)
	if err != nil {
		return err
	}
	opts, err = opts.WithExecution(piop.ProofExecution{Policy: cfg.ExecutionPolicy})
	if err != nil {
		return err
	}
	return verifyIntGenISISPresentation(
		cfg.PresentationPath,
		cfg.VerifierStatePath,
		verifierKey,
		publicParams,
		ringQ,
		opts,
		cfg.CoreVerification,
	)
}

func intGenISISShowingOpts(ringDegree int, profile credential.Profile) (piop.ProfileConfig, error) {
	opts, err := piop.NewShowingProfileConfig(profile)
	if err != nil {
		return piop.ProfileConfig{}, err
	}
	parameters, err := opts.Parameters()
	if err != nil {
		return piop.ProfileConfig{}, err
	}
	if ringDegree != 0 && ringDegree != parameters.RingDegree {
		return piop.ProfileConfig{}, fmt.Errorf("showing ring degree=%d want %d", ringDegree, parameters.RingDegree)
	}
	return opts, nil
}

func verifyIntGenISISPresentation(path, verifierStatePath string, verifierKey credential.IntGenISISVerifierKey, publicParams credential.PublicParams, ringQ *ring.Ring, opts piop.ProfileConfig, coreVerification *time.Duration) error {
	codecParams, err := credential.IntGenISISPresentationCodecParametersFor(publicParams, verifierKey)
	if err != nil {
		return fmt.Errorf("derive trusted presentation codec parameters: %w", err)
	}
	pres, err := credential.LoadIntGenISISPresentation(path, codecParams)
	if err != nil {
		return artifactFailure(err)
	}
	B, err := loadBAsNTT(ringQ, publicParams)
	if err != nil {
		return err
	}
	A, err := buildIntGenISISSignatureMatrixFromRows(ringQ, verifierKey.NTRUPublic)
	if err != nil {
		return err
	}
	cm, err := commitment.MatrixFromCoeff(ringQ, publicParams.CM)
	if err != nil {
		return fmt.Errorf("lift C_M: %w", err)
	}
	as, err := commitment.MatrixFromCoeff(ringQ, publicParams.AS)
	if err != nil {
		return fmt.Errorf("lift A_s: %w", err)
	}
	profileBinding, err := publicParams.TranscriptBinding()
	if err != nil {
		return fmt.Errorf("resolve showing transcript binding: %w", err)
	}
	verifyProof := func(bound credential.IntGenISISPresentation, _ credential.IntGenISISPresentationCodecParameters) (bool, error) {
		statement := piop.ShowingStatement{
			SignatureMatrix: A, HashMatrix: B, MessageMatrix: cm, RandomnessMatrix: as,
			Tag: append([]int64(nil), bound.Tag...), CommitmentBound: publicParams.CommitmentBound,
			HashInputBound: publicParams.HashInputBound, X0Length: publicParams.EllX0,
			SignatureBound: verifierKey.SignatureBound, RingDegree: int(ringQ.N),
			HashRelation: publicParams.HashRelation, ProfileBinding: profileBinding,
		}
		codec, codecErr := piop.PrepareShowingProofContext(statement, opts)
		if codecErr != nil {
			return false, fmt.Errorf("prepare canonical presentation proof codec: %w", codecErr)
		}
		proof, decodeErr := piop.UnmarshalCanonicalProofPrepared(bound.CanonicalProof, codec, opts.Recorder())
		if decodeErr != nil {
			return false, artifactFailure(fmt.Errorf("decode canonical presentation proof: %w", decodeErr))
		}
		prepared, prepareErr := piop.PrepareIntGenISISShowingContext(statement, opts)
		if prepareErr != nil {
			return false, fmt.Errorf("prepare IntGenISIS showing verification: %w", prepareErr)
		}
		verifyStarted := time.Now()
		verified, verifyErr := piop.VerifyIntGenISISShowingPrepared(statement, proof, opts, prepared)
		if coreVerification != nil {
			*coreVerification += time.Since(verifyStarted)
		}
		if verifyErr != nil {
			return false, verificationFailure(verifyErr)
		}
		return verified, nil
	}
	accepted, verifyErr := credential.VerifyAndAccept(pres, publicParams, verifierKey, verifierStatePath, verifyProof)
	if verifyErr != nil || !accepted {
		return rateLimitFailure(fmt.Errorf("rate-limit presentation acceptance failed: accepted=%v err=%v", accepted, verifyErr))
	}
	return nil
}

func intGenISISFieldElemFromSigned(v int64, q uint64) prf.Elem {
	if v >= 0 {
		return prf.Elem(uint64(v) % q)
	}
	neg := uint64(-v) % q
	if neg == 0 {
		return 0
	}
	return prf.Elem((q - neg) % q)
}

func loadPRFParamsFromIntGenISISState(st credential.IntGenISISState) (*prf.Params, string, error) {
	profile, ok := credential.LookupProfile(st.ProfileID)
	if !ok {
		return nil, "", fmt.Errorf("unknown credential profile %q", st.ProfileID)
	}
	return loadProfilePRFParams(profile, st.PRFParamsPath)
}

func buildIntGenISISSignatureMatrixFromRows(r *ring.Ring, ntruPublic [][]int64) ([][]*ring.Poly, error) {
	if len(ntruPublic) == 0 || len(ntruPublic[0]) != int(r.N) {
		return nil, fmt.Errorf("intgenisis state missing NTRU public row of length %d", r.N)
	}
	hNTT := polyFromInt64(r, ntruPublic[0])
	r.NTT(hNTT, hNTT)
	negHNTT := r.NewPoly()
	r.Neg(hNTT, negHNTT)
	// Lattigo's Neg represents -0 as q. Public statement encoding requires the
	// unique representative in [0,q), so reduce before A enters the transcript.
	r.Reduce(negHNTT, negHNTT)
	one := r.NewPoly()
	one.Coeffs[0][0] = 1 % r.Modulus[0]
	r.NTT(one, one)
	return [][]*ring.Poly{{negHNTT, one}}, nil
}

func buildIntGenISISWitnessFromState(r *ring.Ring, st credential.IntGenISISState, B []*ring.Poly, packedNCols int) (piop.ShowingWitness, error) {
	if len(st.SigS1) != int(r.N) || len(st.SigS2) != int(r.N) {
		return piop.ShowingWitness{}, fmt.Errorf("intgenisis state missing sig_s1/sig_s2 rows")
	}
	x1Rows := polysFromInt64(r, st.X1)
	if len(x1Rows) != 1 {
		return piop.ShowingWitness{}, fmt.Errorf("x1 rows=%d want 1", len(x1Rows))
	}
	if len(B) != 3+len(st.X0) {
		return piop.ShowingWitness{}, fmt.Errorf("b rows=%d want %d", len(B), 3+len(st.X0))
	}
	x1ForInverse := r.NewPoly()
	ring.Copy(x1Rows[0], x1ForInverse)
	zNTT, err := bbtran.ComputeBBTranInverse(r, B[len(B)-1], x1ForInverse)
	if err != nil {
		return piop.ShowingWitness{}, fmt.Errorf("compute Z from x1: %w", err)
	}
	zCoeff := r.NewPoly()
	ring.Copy(zNTT, zCoeff)
	r.InvNTT(zCoeff, zCoeff)
	return piop.ShowingWitness{
		Signature: []*ring.Poly{polyFromInt64(r, st.SigS1), polyFromInt64(r, st.SigS2)},
		Message:   polyFromInt64(r, st.M[0]), Attributes: polyFromInt64(r, st.MAttr[0]),
		PRFKey: polyFromInt64(r, st.K[0]), Randomness: polysFromInt64(r, st.S),
		Error: polysFromInt64(r, st.E), HashMu: polysFromInt64(r, st.MuSig),
		HashX0: polysFromInt64(r, st.X0), HashX1: x1Rows[0], AuxiliaryZ: zCoeff,
		PackedNCols: packedNCols,
	}, nil
}

func elemsToCanonicalScalars(vals []prf.Elem) []int64 {
	out := make([]int64, len(vals))
	for i, v := range vals {
		out[i] = int64(v)
	}
	return out
}
