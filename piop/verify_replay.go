package piop

import (
	"bytes"
	"errors"
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

type nizkConstraintReplayInput struct {
	Proof  *Proof
	Replay *constraintReplay
	Field  *kf.Field
	QK     []*kPoly
	NCols  int
}

func verifyNIZKConstraintReplay(in nizkConstraintReplayInput) error {
	if in.Replay == nil || in.Replay.Eval == nil {
		return errors.New("VerifyNIZK: missing constraint replay; use verifyNIZKWithReplay")
	}
	// The DECS opening is over the physical small-field PCS matrix. Its row
	// width is not the logical relation width: each witness layer carries up
	// to NCols logical rows by columns. Reconstruct and check the verifier-owned
	// logical rows from authenticated VTargets below instead of treating those
	// two dimensions as interchangeable.
	return verifyNIZKKPointReplay(in)
}

func verifyNIZKKPointReplay(in nizkConstraintReplayInput) error {
	proof, replay := in.Proof, in.Replay
	if replay.EvalK == nil {
		return errors.New("VerifyNIZK: missing K evaluator for θ>1 replay")
	}
	if !proofUsesSmallFieldLVCS(proof) {
		return errors.New("VerifyNIZK: retained replay requires small-field LVCS")
	}
	vTargets := proof.VTargetsMatrix()
	witnessCount := replay.RowCount
	if witnessCount <= 0 {
		return errors.New("VerifyNIZK: missing verifier-owned witness count")
	}
	capacity := proof.SmallField.WitnessLayers * in.NCols
	if witnessCount > capacity {
		return fmt.Errorf("VerifyNIZK: smallfield K replay witness count %d exceeds replay capacity %d", witnessCount, capacity)
	}
	replayRows := proof.SmallField.WitnessLayers * proof.Theta
	if replayRows <= 0 || replayRows > len(vTargets) {
		return fmt.Errorf("VerifyNIZK: invalid smallfield K replay rows=%d vtargets=%d", replayRows, len(vTargets))
	}
	if len(proof.KPoint) != 1 || len(in.QK) != 1 {
		return errors.New("VerifyNIZK: retained semantic mask path requires ell_prime=rho=1")
	}
	shape, err := deriveSmallFieldMaskShape(proof.MaskDegreeBound, proof.PCSNColsUsed, proof.Theta)
	if err != nil {
		return fmt.Errorf("VerifyNIZK: retained mask shape: %w", err)
	}
	if proof.MaskRowCount != shape.RowsPerMask {
		return fmt.Errorf("VerifyNIZK: retained mask rows=%d want=%d", proof.MaskRowCount, shape.RowsPerMask)
	}
	value, err := smallFieldMaskEvalFromVTargets(in.Field, in.Field.Phi(proof.KPoint[0]), vTargets, replayRows, shape)
	if err != nil {
		return fmt.Errorf("VerifyNIZK: reconstruct authenticated M(e): %w", err)
	}
	return evaluateRetainedConstraintsOnKPoints(evalKInput{
		K: in.Field, KPoints: proof.KPoint, VTargets: vTargets[:replayRows], QK: in.QK, MaskValues: []kf.Elem{value},
		GammaPrimeK: proof.GammaPrimeK, GammaAggK: proof.GammaAggK, EvalParallel: replay.EvalKParallel,
		AggregateDot: replay.AggregateDotK, AggregateCount: replay.AggregateCount, WitnessCount: witnessCount,
		Eval: replay.EvalK,
	})
}

// verifyTailChallenge binds the positional opening set to the fourth
// Fiat--Shamir digest under the complete protocol identity.
func verifyTailChallenge(identity protocolid.Binding, h4 []byte, tail []int, start, length, count int) error {
	if !decsHashWidthSupportedForFS(len(h4) * 8) {
		return fmt.Errorf("invalid protocol Fiat-Shamir round-4 digest width %d", len(h4))
	}
	if start < 0 || length < 0 || count < 0 || count > length || len(tail) != count {
		return fmt.Errorf("invalid trusted tail geometry start=%d length=%d count=%d actual=%d", start, length, count, len(tail))
	}
	rng, err := newFSRNGForBinding(identity, protocolid.PurposeTailChallenge, h4)
	if err != nil {
		return err
	}
	expected, err := sampleDistinctIndices(
		start,
		length,
		count,
		rng,
	)
	if err != nil {
		return fmt.Errorf("sample Fiat-Shamir tail challenge: %w", err)
	}
	if !equalIntSlices(tail, expected) {
		return errors.New("Fiat-Shamir tail challenge mismatch")
	}
	return nil
}

func verifyRoundDigest(fs *fsTranscript, round int, ctr uint64, material [][]byte, expected []byte, kappa int) ([]byte, error) {
	if fs == nil {
		return nil, errors.New("nil Fiat-Shamir transcript state")
	}
	if round < 0 || round >= len(fs.h) {
		return nil, fmt.Errorf("invalid Fiat-Shamir round %d", round)
	}
	if len(expected)*8 != fs.params.OutputBits {
		return nil, fmt.Errorf("round %d digest width=%d bits want=%d", round, len(expected)*8, fs.params.OutputBits)
	}
	digest, err := fs.expandRoundAt(round, material, ctr)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(digest, expected) {
		return nil, fmt.Errorf("digest mismatch in round %d", round)
	}
	if !hasZeroPrefix(digest, kappa) {
		return nil, fmt.Errorf("grinding predicate failed in round %d", round)
	}
	fs.h[round] = append([]byte(nil), digest...)
	fs.ctr[round] = ctr
	return digest, nil
}

func validateProofFSDigestWidths(proof *Proof) error {
	if proof == nil {
		return errors.New("nil proof")
	}
	wantBits := proof.FSOutputBits
	if !decsHashWidthSupportedForFS(wantBits) {
		return fmt.Errorf("protocol Fiat-Shamir output bits=%d are invalid", wantBits)
	}
	for i, digest := range proof.Digests {
		if len(digest)*8 != wantBits {
			return fmt.Errorf("round %d digest width=%d bits want=%d", i, len(digest)*8, wantBits)
		}
	}
	return nil
}
