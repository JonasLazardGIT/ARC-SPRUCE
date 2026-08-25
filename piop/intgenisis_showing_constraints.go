package piop

import (
	"fmt"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func buildIntGenISISShowingConstraintShapePrepared(ringQ *ring.Ring, pub publicInputs, layout rowLayout, rowCount int, omega []uint64, phase *PhaseRecorder, prepared *IntGenISISShowingPreparedContext) (constraintShape, error) {
	constraintsStart := phaseTimingStart(phase)
	if phase != nil {
		defer func() {
			phase.RecordDuration("showing.constraints.total", time.Since(constraintsStart))
		}()
	}
	if ringQ == nil {
		return constraintShape{}, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 {
		return constraintShape{}, fmt.Errorf("empty omega")
	}
	if !pub.IntGenISIS {
		return constraintShape{}, fmt.Errorf("IntGenISIS showing constraints require IntGenISIS public inputs")
	}
	if pub.HashInputBound != credential.IntGenISISHashInputBound {
		return constraintShape{}, fmt.Errorf("hash_input_bound=%d want %d", pub.HashInputBound, credential.IntGenISISHashInputBound)
	}
	layoutSpec := layout.IntGenISISShowing
	if err := validateIntGenISISShowingPackedLayout(layoutSpec, rowCount); err != nil {
		return constraintShape{}, err
	}
	if len(pub.A) != 1 || len(pub.A[0]) != layoutSpec.UCount {
		return constraintShape{}, fmt.Errorf("a dimensions=%dx? want 1x%d", len(pub.A), layoutSpec.UCount)
	}
	if len(pub.B) != 3+layoutSpec.X0Count {
		return constraintShape{}, fmt.Errorf("b length=%d want %d", len(pub.B), 3+layoutSpec.X0Count)
	}
	if len(pub.CM) != layoutSpec.ECount || len(pub.CM[0]) != layoutSpec.MCount || len(pub.AS) != layoutSpec.ECount || len(pub.AS[0]) != layoutSpec.SCount {
		return constraintShape{}, fmt.Errorf("commitment public dimensions mismatch")
	}

	q := ringQ.Modulus[0]
	compressionSpec := intGenISISMSECompressionSpec{}
	if layoutSpec.MSECompressionLevel > 0 {
		var err error
		compressionSpec, err = newIntGenISISMSECompressionSpecForBound(q, layoutSpec.MSECompressionLevel, pub.BoundB)
		if err != nil {
			return constraintShape{}, err
		}
	}
	hashCompressionSpec, err := newIntGenISISMSECompressionSpecForBound(q, 1, pub.HashInputBound)
	if err != nil {
		return constraintShape{}, err
	}
	if hashCompressionSpec.Descriptor.PackWidth != ternaryCarrierPackWidth || hashCompressionSpec.Descriptor.DecodeDegree != ternaryCarrierAlphabet-1 || hashCompressionSpec.Descriptor.MembershipDeg != ternaryCarrierAlphabet {
		return constraintShape{}, fmt.Errorf("retained hash carrier compiler mismatch")
	}

	if prepared == nil || len(prepared.domainPoints) == 0 {
		return constraintShape{}, fmt.Errorf("retained showing constraint shape requires a prepared domain")
	}
	replayStart := phaseTimingStart(phase)
	replay, err := prepared.retainedReplayForLayout(layout)
	if phase != nil {
		phase.RecordDuration("showing.constraints.replay_plan", time.Since(replayStart))
	}
	if err != nil {
		return constraintShape{}, fmt.Errorf("retained showing replay plan: %w", err)
	}
	metadataStart := phaseTimingStart(phase)
	shape, err := buildIntGenISISShowingConstraintShape(ringQ, pub, layout, omega, compressionSpec, hashCompressionSpec, replay)
	if phase != nil {
		phase.RecordDuration("showing.constraints.semantic_metadata", time.Since(metadataStart))
	}
	return shape, err
}

func buildIntGenISISShowingConstraintShape(
	ringQ *ring.Ring,
	pub publicInputs,
	layout rowLayout,
	omega []uint64,
	compressionSpec, hashCompressionSpec intGenISISMSECompressionSpec,
	replay *intGenISISShowingReplayConfig,
) (constraintShape, error) {
	if ringQ == nil || layout.IntGenISISShowing == nil || len(omega) == 0 {
		return constraintShape{}, fmt.Errorf("retained semantic metadata: missing ring, layout, or omega")
	}
	if replay == nil {
		return constraintShape{}, fmt.Errorf("retained semantic metadata: missing prepared replay plan")
	}
	fparCount, faggCount, err := replay.semanticConstraintShape()
	if err != nil {
		return constraintShape{}, fmt.Errorf("retained semantic metadata shape: %w", err)
	}
	layoutSpec := layout.IntGenISISShowing
	if fparCount <= 0 || faggCount <= 0 {
		return constraintShape{}, fmt.Errorf("retained semantic metadata: invalid family counts parallel=%d aggregate=%d", fparCount, faggCount)
	}
	sigBound, err := intGenISISSignatureBoundFromPublic(pub)
	if err != nil {
		return constraintShape{}, err
	}
	shortSpec, err := intGenISISUShortnessLayoutSpec(ringQ, layoutSpec, sigBound)
	if err != nil {
		return constraintShape{}, err
	}
	shortDegree := signatureShortnessMaxDegree(shortSpec)
	shortDegree = maxInt(shortDegree, intGenISISDirectSignatureRangeDegree(sigBound))
	parallelDegree := maxInt(maxInt(maxInt(2, intGenISISMembershipDegree(pub.BoundB)), ternaryCarrierAlphabet), maxInt(shortDegree, compressionSpec.Descriptor.MembershipDeg))
	concreteAggregateDegree := maxInt(maxInt(maxInt(2, compressionSpec.Descriptor.DecodeDegree), hashCompressionSpec.Descriptor.DecodeDegree), 3)
	if concreteAggregateDegree > intGenISISConcreteAggregateDegreeBound {
		return constraintShape{}, fmt.Errorf(
			"compiled showing aggregate degree=%d exceeds concrete bound %d",
			concreteAggregateDegree, intGenISISConcreteAggregateDegreeBound,
		)
	}
	return constraintShape{
		ParallelCount:  fparCount,
		AggregateCount: faggCount,
		ParallelAlgDeg: parallelDegree,
		// Keep the paper-conservative d'=9 ledger even though every concrete
		// aggregate expression is bounded by degree eight above.
		AggregatedAlgDeg: intGenISISPaperAggregateDegree,
	}, nil
}
