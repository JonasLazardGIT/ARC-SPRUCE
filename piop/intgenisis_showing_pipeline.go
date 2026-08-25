package piop

import (
	"bytes"
	"fmt"
	"reflect"
	"time"

	"arc-spruce.invalid/artifact/credential"
	swDomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// PrepareIntGenISISShowingContext precomputes public/domain state for repeated
// IntGenISIS showing proofs. The returned context does not contain witness
// material and does not affect proof verification.
func PrepareIntGenISISShowingContext(statement ShowingStatement, config ProfileConfig) (*IntGenISISShowingPreparedContext, error) {
	pub := statement.publicInputs()
	opts := config.options
	if err := validateProfileConfig(opts); err != nil {
		return nil, err
	}
	identity, err := opts.protocolBinding()
	if err != nil {
		return nil, err
	}
	if err := rejectIntGenISISUnsupportedDegreeCappedModes(opts); err != nil {
		return nil, err
	}
	if opts.Phase != protocolid.PhaseShowing {
		return nil, fmt.Errorf("IntGenISIS showing requires the credential showing phase")
	}
	pub = clonePublicInputsOwned(pub)
	pub.IntGenISIS = true
	var (
		ringQ          *ring.Ring
		omega          []uint64
		domainPoints   []uint64
		preparedDomain *swDomain.Prepared
		pcsNCols       int
	)
	ringQ, err = loadParamsRingForOpts(opts)
	if err != nil {
		return nil, fmt.Errorf("load params: %w", err)
	}
	witnessNCols := opts.NCols
	if witnessNCols <= 0 {
		return nil, fmt.Errorf("invalid witness ncols=%d", witnessNCols)
	}
	pcsNCols = opts.LVCSNCols
	if pcsNCols < witnessNCols {
		return nil, fmt.Errorf("invalid lvcs ncols=%d (must be >= witness ncols=%d)", pcsNCols, witnessNCols)
	}
	nLeaves := opts.NLeaves
	if nLeaves <= 0 {
		return nil, fmt.Errorf("invalid leaf count=%d", nLeaves)
	}
	domainStart := phaseTimingStart(opts.PhaseRecorder)
	preparedDomain, _, err = prepareRetainedDomain(identity, ringQ.Modulus[0], nLeaves, witnessNCols, pcsNCols, opts.Ell)
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration("showing.domain_preparation", time.Since(domainStart))
	}
	if err != nil {
		return nil, fmt.Errorf("explicit domain: %w", err)
	}
	omega = preparedDomain.CopyRange(0, pcsNCols)
	domainPoints = preparedDomain.CopyPoints()
	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, int(ringQ.N), opts)
	if err != nil {
		return nil, err
	}
	if err := validateCanonicalTargetPublicBindings(pub, opts, canonicalProofShowing); err != nil {
		return nil, fmt.Errorf("PIOP: strict showing target binding: %w", err)
	}
	publicBinding, err := canonicalPublicInputsBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical prepared public binding: %w", err)
	}
	params, err := loadPRFParamsForOpts(opts)
	if err != nil {
		return nil, fmt.Errorf("load prf params: %w", err)
	}
	expectedLayout, err := expectedIntGenISISShowingLayout(ringQ, pub, opts)
	if err != nil {
		return nil, fmt.Errorf("derive prepared IntGenISIS showing layout: %w", err)
	}
	replay, err := newIntGenISISShowingReplayConfig(
		ringQ,
		pub,
		expectedLayout,
		omega[:witnessNCols],
		domainPoints,
		opts.ExecutionPolicy.semanticWorkerCount(),
	)
	if err != nil {
		return nil, fmt.Errorf("prepare IntGenISIS showing verifier replay: %w", err)
	}
	storedOpts := opts
	storedOpts.PhaseRecorder = nil
	storedOpts.ExecutionPolicy = ExecutionPolicy{}
	storedOpts.Entropy = nil
	return &IntGenISISShowingPreparedContext{
		pub:            pub,
		opts:           storedOpts,
		ringQ:          ringQ,
		omega:          append([]uint64(nil), omega...),
		domainPoints:   append([]uint64(nil), domainPoints...),
		preparedDomain: preparedDomain,
		publicBinding:  append([]byte(nil), publicBinding...),
		pcsNCols:       pcsNCols,
		prfKeyLength:   params.LenKey,
		retainedReplay: replay,
	}, nil
}

func validateIntGenISISShowingPreparedReuse(ctx *IntGenISISShowingPreparedContext, pub publicInputs, opts proofConfig) error {
	if ctx == nil || ctx.ringQ == nil {
		return fmt.Errorf("prepared IntGenISIS showing context is incomplete")
	}
	pub.IntGenISIS = true
	ownedPublic := clonePublicInputsOwned(pub)
	boundPublic, err := bindIntGenISISPublicExtrasWithOpts(ownedPublic, int(ctx.ringQ.N), opts)
	if err != nil {
		return err
	}
	if err := validateCanonicalTargetPublicBindings(boundPublic, opts, canonicalProofShowing); err != nil {
		return fmt.Errorf("PIOP: strict showing target binding: %w", err)
	}
	binding, err := canonicalPublicInputsBytes(boundPublic)
	if err != nil {
		return fmt.Errorf("PIOP: canonical prepared public binding: %w", err)
	}
	if !bytes.Equal(binding, ctx.publicBinding) {
		return fmt.Errorf("prepared IntGenISIS showing public-input binding mismatch")
	}
	cachedBinding, err := canonicalPublicInputsBytes(ctx.pub)
	if err != nil {
		return fmt.Errorf("PIOP: cached prepared public binding: %w", err)
	}
	if !bytes.Equal(cachedBinding, ctx.publicBinding) {
		return fmt.Errorf("prepared IntGenISIS showing cached public inputs changed after preparation")
	}
	opts.PhaseRecorder = nil
	opts.ExecutionPolicy = ExecutionPolicy{}
	opts.Entropy = nil
	if !reflect.DeepEqual(opts, ctx.opts) {
		return fmt.Errorf("prepared IntGenISIS showing proof options mismatch")
	}
	return nil
}

// BuildIntGenISISShowingCombinedPrepared builds an IntGenISIS showing proof
// using a reusable public prepared context.
func BuildIntGenISISShowingCombinedPrepared(statement ShowingStatement, witness ShowingWitness, config ProfileConfig, prepared *IntGenISISShowingPreparedContext) (*Proof, error) {
	pub, wit := statement.publicInputs(), witness.witnessInputs()
	proof, _, err := buildIntGenISISShowingCombinedPreparedWithState(pub, wit, config.options, prepared)
	return proof, err
}

func buildIntGenISISShowingCombinedPreparedWithState(pub publicInputs, wit witnessInputs, opts proofConfig, ctx *IntGenISISShowingPreparedContext) (*Proof, *preparedCredentialBuild, error) {
	if err := validateProfileConfig(opts); err != nil {
		return nil, nil, err
	}
	if ctx == nil {
		return nil, nil, fmt.Errorf("prepared IntGenISIS showing context is required")
	}
	if err := validateIntGenISISShowingPreparedReuse(ctx, pub, opts); err != nil {
		return nil, nil, err
	}
	if wit.CoeffNativeShowing == nil {
		return nil, nil, fmt.Errorf("IntGenISIS showing requires coeff-native witness")
	}
	pub = ctx.pub
	phaseRecorder := opts.PhaseRecorder
	executionPolicy := opts.ExecutionPolicy
	entropy := opts.Entropy
	opts = ctx.opts
	if err := validateProfileConfig(opts); err != nil {
		return nil, nil, err
	}
	if phaseRecorder != nil {
		opts.PhaseRecorder = phaseRecorder
	}
	opts.ExecutionPolicy = executionPolicy
	opts.Entropy = entropy
	ringQ := ctx.ringQ
	if ringQ == nil {
		return nil, nil, fmt.Errorf("prepared IntGenISIS showing context has nil ring")
	}
	if len(ctx.omega) == 0 {
		return nil, nil, fmt.Errorf("prepared IntGenISIS showing context has empty omega")
	}
	{
		omega := append([]uint64(nil), ctx.omega...)
		pcsNCols := ctx.pcsNCols
		witnessNCols := opts.NCols
		if witnessNCols <= 0 {
			return nil, nil, fmt.Errorf("prepared IntGenISIS showing witness ncols=%d", witnessNCols)
		}
		if pcsNCols < witnessNCols {
			return nil, nil, fmt.Errorf("prepared IntGenISIS showing context lvcs ncols=%d < witness ncols=%d", pcsNCols, witnessNCols)
		}
		rowsStart := phaseTimingStart(opts.PhaseRecorder)
		rows, rowInputs, layout, decsParams, maskRowOffset, _, witnessCount, _, builtNCols, err := buildCredentialRowsShowingIntGenISIS(ringQ, pub, wit, ctx.prfKeyLength, opts, omega[:witnessNCols])
		if opts.PhaseRecorder != nil {
			opts.PhaseRecorder.RecordDuration("showing.rows", time.Since(rowsStart))
		}
		if err != nil {
			return nil, nil, fmt.Errorf("build IntGenISIS showing rows: %w", err)
		}
		requiredPCSNCols := requiredExplicitPCSNColsForRows(ringQ, rowInputs, opts.Ell)
		if requiredPCSNCols > pcsNCols {
			return nil, nil, fmt.Errorf("prepared explicit PCS width %d is too small for committed row degree; need at least %d", pcsNCols, requiredPCSNCols)
		}
		shape, err := buildIntGenISISShowingConstraintShapePrepared(ringQ, pub, layout, len(rows), omega[:builtNCols], opts.PhaseRecorder, ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("build IntGenISIS showing constraints: %w", err)
		}
		credentialBuild := &preparedCredentialBuild{
			ringQ:                      ringQ,
			rows:                       rows,
			rowInputs:                  rowInputs,
			rowLayout:                  layout,
			decsParams:                 decsParams,
			maskRowOffset:              maskRowOffset,
			witnessCount:               witnessCount,
			witnessNCols:               builtNCols,
			omega:                      omega,
			omegaWitness:               append([]uint64(nil), omega[:builtNCols]...),
			domainPoints:               append([]uint64(nil), ctx.domainPoints...),
			preparedDomain:             ctx.preparedDomain,
			relationIdentity:           pub.HashRelation,
			authenticatedRowProvenance: true,
			showingReplay:              ctx.retainedReplayConfig(),
		}
		proof, err := buildCredentialProofPrepared(pub, wit, shape, opts, credentialBuild)
		if err != nil {
			return nil, nil, err
		}
		return proof, credentialBuild, nil
	}
}

// VerifyIntGenISISShowingPrepared verifies a showing proof with the same
// immutable public preparation used by construction and canonical replay.
func VerifyIntGenISISShowingPrepared(statement ShowingStatement, proof *Proof, config ProfileConfig, prepared *IntGenISISShowingPreparedContext) (bool, error) {
	pub := statement.publicInputs()
	opts := config.options
	if proof == nil {
		return false, fmt.Errorf("nil proof")
	}
	if prepared == nil {
		return false, fmt.Errorf("prepared IntGenISIS showing context is required")
	}
	if err := validateIntGenISISShowingPreparedReuse(prepared, pub, opts); err != nil {
		return false, err
	}
	if err := validateIntGenISISVerifierOptions(pub, opts); err != nil {
		return false, err
	}
	if err := rejectIntGenISISUnsupportedDegreeCappedModes(opts); err != nil {
		return false, err
	}
	pub.IntGenISIS = true
	var err error
	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, pub.RingDegree, opts)
	if err != nil {
		return false, err
	}
	if err := validateCanonicalTargetPublicBindings(pub, opts, canonicalProofShowing); err != nil {
		return false, fmt.Errorf("PIOP: strict showing target binding: %w", err)
	}
	ringQ, err := credential.LoadRingWithDegree(pub.RingDegree)
	if err != nil {
		return false, err
	}
	expectedLayout, err := expectedIntGenISISShowingLayout(ringQ, pub, opts)
	if err != nil {
		return false, err
	}
	if err := validateIntGenISISProofDegreeMetadata(proof, pub, opts); err != nil {
		return false, err
	}
	if err := validateIntGenISISProofEnvelope(proof, expectedLayout, pub, opts); err != nil {
		return false, err
	}
	replay := prepared.retainedReplayConfig()
	if replay == nil {
		return false, fmt.Errorf("prepared IntGenISIS showing replay is incomplete")
	}
	if proof.rowLayout.IntGenISISShowing == nil || !reflect.DeepEqual(replay.Layout, *proof.rowLayout.IntGenISISShowing) {
		return false, fmt.Errorf("prepared IntGenISIS showing replay layout mismatch")
	}
	return verifyCredentialProof(proof, pub, opts, replay)
}
