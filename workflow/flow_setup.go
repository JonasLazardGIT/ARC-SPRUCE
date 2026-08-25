package workflow

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"arc-spruce.invalid/artifact/commitment"
	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	bbtran "arc-spruce.invalid/artifact/internal/bbtran"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
	"arc-spruce.invalid/artifact/ntru/signverify"
	"github.com/tuneinsight/lattigo/v4/utils"
)

const ntruKeygenAttempts = 16

func setupIntGenISISPublicForProfile(ctx context.Context, outPath string, profile credential.IntGenISISProfile, bPath string, manifest *credential.Profile, random io.Reader) error {
	if manifest == nil {
		return fmt.Errorf("missing retained profile for public-parameter setup")
	}
	if manifest.PrimitiveProfileID != profile.Name {
		return fmt.Errorf("profile %s binds primitive profile %q, got %q", manifest.ID, manifest.PrimitiveProfileID, profile.Name)
	}
	ringQ, err := credential.LoadRingWithDegree(profile.N)
	if err != nil {
		return fmt.Errorf("load ring: %w", err)
	}
	if profile.Q != 0 && ringQ.Modulus[0] != profile.Q {
		return fmt.Errorf("profile %s q=%d incompatible with loaded ring q=%d", profile.Name, profile.Q, ringQ.Modulus[0])
	}
	if bPath == "" {
		bPath = filepath.Join(filepath.Dir(outPath), fmt.Sprintf("Bmatrix.%s.json", profile.Name))
	}
	for _, path := range []string{outPath, bPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing %s", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat %s: %w", path, err)
		}
	}
	if random == nil {
		return fmt.Errorf("missing public-parameter entropy")
	}
	prngKey := make([]byte, 64)
	if _, err := io.ReadFull(random, prngKey); err != nil {
		return fmt.Errorf("read public-matrix entropy: %w", err)
	}
	prng, err := utils.NewKeyedPRNG(prngKey)
	if err != nil {
		return fmt.Errorf("new prng: %w", err)
	}
	B, err := bbtran.GenerateBWithX0Len(ringQ, prng, profile.EllX0)
	if err != nil {
		return fmt.Errorf("generate B: %w", err)
	}
	coeffs := make([][]uint64, len(B))
	for i := range B {
		coeffs[i] = append([]uint64(nil), B[i].Coeffs[0]...)
	}
	if err := credential.ValidateBMatrixCanonical(coeffs, ringQ.Modulus[0]); err != nil {
		return fmt.Errorf("validate generated B matrix: %w", err)
	}
	bMatrix, err := credential.BuildBMatrixArtifact(coeffs)
	if err != nil {
		return fmt.Errorf("construct B matrix artifact: %w", err)
	}
	bMatrixDigest, err := credential.BMatrixSemanticDigest(bMatrix, ringQ.Modulus[0])
	if err != nil {
		return fmt.Errorf("digest B matrix: %w", err)
	}
	cm, err := commitment.GenerateUniformCoeffMatrixWithReader(ringQ, profile.NC, profile.EllM, random)
	if err != nil {
		return fmt.Errorf("generate C_M: %w", err)
	}
	as, err := commitment.GenerateUniformCoeffMatrixWithReader(ringQ, profile.NC, profile.KS, random)
	if err != nil {
		return fmt.Errorf("generate A_s: %w", err)
	}
	params := credential.PublicParams{
		Modulus:              ringQ.Modulus[0],
		HashRelation:         credential.HashRelationBBTran,
		BPath:                bPath,
		HashMatrixDigest:     bMatrixDigest,
		BoundB:               credential.IntGenISISLiveBound,
		CommitmentBound:      credential.IntGenISISLiveBound,
		RingDegree:           profile.N,
		CM:                   cm,
		AS:                   as,
		EllM:                 profile.EllM,
		KS:                   profile.KS,
		NC:                   profile.NC,
		EllMuSig:             profile.EllMuSig,
		EllX0:                profile.EllX0,
		EllX1:                profile.EllX1,
		HashInputBound:       profile.HashInputBound,
		SignaturePreimageLen: profile.SignaturePreimageLen,
		MLWEHidingBits:       profile.MLWEHidingBits,
		MSISBindingBits:      profile.MSISBindingBits,
		CommitmentSecurity:   profile.CommitmentSecurity.ClonePtr(),
		TargetDim:            profile.NC,
		X0Len:                profile.EllX0,
	}
	if err := params.BindProfile(*manifest); err != nil {
		return fmt.Errorf("bind public params to profile: %w", err)
	}
	bMatrixJSON, err := credential.MarshalBMatrixArtifactValue(bMatrix)
	if err != nil {
		return fmt.Errorf("marshal B matrix: %w", err)
	}
	publicJSON, err := credential.MarshalPublicParams(params)
	if err != nil {
		return err
	}
	return publishPublicSetup(ctx, bPath, bMatrixJSON, outPath, publicJSON)
}

func publishPublicSetup(ctx context.Context, bPath string, bMatrixJSON []byte, publicPath string, publicJSON []byte) error {
	batch, err := artifactio.NewCreateBatch(ctx, []artifactio.File{
		{Path: bPath, Data: bMatrixJSON, Perm: 0o644},
		{Path: publicPath, Data: publicJSON, Perm: 0o644},
	})
	if err != nil {
		return err
	}
	defer batch.Abort() //nolint:errcheck
	return batch.Commit()
}

func setupNTRUKeys(ctx context.Context, ringDegree int, paramsOut, publicOut, privateOut string, profile credential.Profile, random io.Reader, keyGenerationDuration *time.Duration) error {
	ringQ, err := credential.LoadRingWithDegree(ringDegree)
	if err != nil {
		return fmt.Errorf("load ring: %w", err)
	}
	selectedN := int(ringQ.N)
	if selectedN != 1024 {
		return fmt.Errorf("unsupported NTRU ring_degree=%d; the retained degree is 1024", selectedN)
	}
	if paramsOut == "" || publicOut == "" || privateOut == "" {
		return fmt.Errorf("NTRU parameter, public-key, and private-key paths are required")
	}
	for _, path := range []string{paramsOut, publicOut, privateOut} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing %s", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat %s: %w", path, err)
		}
	}
	base, err := ntruartifact.LoadDefaultParams()
	if err != nil {
		return fmt.Errorf("load base NTRU params: %w", err)
	}
	beta := base.Beta
	if profile.NTRUBeta > 0 {
		if profile.NTRUBeta > base.Beta {
			return fmt.Errorf("ntru beta override=%d exceeds base beta=%d", profile.NTRUBeta, base.Beta)
		}
		beta = profile.NTRUBeta
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return fmt.Errorf("derive retained profile manifest: %w", err)
	}
	params, err := ntruartifact.NewProfileBoundSystemParams(selectedN, ringQ.Modulus[0], beta, string(profile.ID), manifestDigest)
	if err != nil {
		return fmt.Errorf("construct NTRU params: %w", err)
	}
	keyGenerationStarted := time.Now()
	public, private, err := generateIssuanceNTRUKeypairWithRetry(params, random)
	if keyGenerationDuration != nil {
		*keyGenerationDuration = time.Since(keyGenerationStarted)
	}
	if err != nil {
		return fmt.Errorf("generate NTRU keypair: %w", err)
	}
	if err := ntruartifact.SaveSetup(ctx, paramsOut, publicOut, privateOut, params, public, private); err != nil {
		return fmt.Errorf("publish NTRU setup: %w", err)
	}
	return nil
}

func generateIssuanceNTRUKeypairWithRetry(params ntruartifact.SystemParams, random io.Reader) (*keys.PublicKey, *keys.PrivateKey, error) {
	generator, err := signverify.NewKeyGenerator(params)
	if err != nil {
		return nil, nil, err
	}
	var lastErr error
	for attempt := 1; attempt <= ntruKeygenAttempts; attempt++ {
		pk, sk, err := generator.Generate(random)
		if err != nil {
			lastErr = err
			continue
		}
		return pk, sk, nil
	}
	return nil, nil, fmt.Errorf("annulus keygen failed after %d protocol attempts: %w", ntruKeygenAttempts, lastErr)
}
