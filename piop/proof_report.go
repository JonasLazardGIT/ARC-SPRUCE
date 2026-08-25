package piop

import (
	"fmt"
	"math"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// ProofSummary contains the only proof measurements needed by normal
// workflows. Full geometry and security policy remain authoritative in the
// profile manifest rather than being duplicated in an execution report.
type ProofSummary struct {
	PaperTranscriptBytes int
	ObservedFSDigestBits [4]int
	FSOutputBits         int
}

// SummarizeProof validates the complete retained soundness and wire policy,
// then returns the small measurement surface used by issuance and showing.
func SummarizeProof(proof *Proof, config ProfileConfig, ringQ *ring.Ring) (ProofSummary, error) {
	opts := config.options
	if proof == nil {
		return ProofSummary{}, fmt.Errorf("nil proof")
	}
	if ringQ == nil {
		return ProofSummary{}, fmt.Errorf("nil ring")
	}
	if err := validateProfileConfig(opts); err != nil {
		return ProofSummary{}, err
	}
	wantFSOutputBits, err := resolveFSOutputBits(opts)
	if err != nil {
		return ProofSummary{}, err
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return ProofSummary{}, err
	}
	if err := validateProtocolWidths(opts); err != nil {
		return ProofSummary{}, err
	}
	if err := validateProofFSDigestWidths(proof); err != nil {
		return ProofSummary{}, err
	}
	if proof.FSOutputBits != wantFSOutputBits {
		return ProofSummary{}, fmt.Errorf("proof Fiat-Shamir output bits=%d want manifest-bound %d", proof.FSOutputBits, wantFSOutputBits)
	}
	if err := validateProofRingDegree(proof, int(ringQ.N)); err != nil {
		return ProofSummary{}, err
	}
	reportOpts := opts
	reportOpts.RingDegree = int(ringQ.N)
	if proof.Lambda != reportOpts.Lambda || proof.Kappa != reportOpts.Kappa || proof.Theta != reportOpts.Theta ||
		proof.NColsUsed != reportOpts.NCols || proof.PCSNColsUsed != reportOpts.LVCSNCols ||
		proof.LVCSNColsUsed != reportOpts.LVCSNCols || proof.NLeavesUsed != reportOpts.NLeaves {
		return ProofSummary{}, fmt.Errorf("proof geometry or Fiat-Shamir parameters do not match the retained profile")
	}
	ncols, lvcsNCols := proof.NColsUsed, proof.PCSNColsUsed
	ell, ellPrime, rho, eta, theta := reportOpts.Ell, reportOpts.EllPrime, reportOpts.Rho, reportOpts.Eta, reportOpts.Theta

	dQ := IntGenISISRelationDegreeBounds().DQ
	if err := validateIntGenISISDegreeCaps(proof.MaskDegreeBound, proof.QDegreeBound, dQ); err != nil {
		return ProofSummary{}, err
	}
	geometry := buildWitnessGeometrySnapshotFromProof(proof)
	x0Len := proof.rowLayout.X0Len
	witnessPolys := geometry.ActualWitnessPolys
	if witnessPolys <= 0 {
		return ProofSummary{}, fmt.Errorf("proof has no retained witness geometry")
	}
	nLeaves := proof.NLeavesUsed

	q := ringQ.Modulus[0]
	fieldSize := float64(q)
	if theta > 1 {
		fieldSize = math.Pow(float64(q), float64(theta))
	}
	decsHashBits := proofDECSHashBits(proof)
	decsTapeBits := proofDECSTapeBits(proof)
	if decsHashBits <= 0 || decsTapeBits <= 0 {
		return ProofSummary{}, fmt.Errorf("proof has invalid DECS hash/tape widths %d/%d", decsHashBits, decsTapeBits)
	}
	sb, err := computeSoundnessBudget(reportOpts, q, fieldSize, fsCollisionSpaceBits(reportOpts.Lambda, len(proof.Salt)), decsHashBits, decsTapeBits, dQ, ncols, lvcsNCols, ell, ellPrime, eta, nLeaves, witnessPolys)
	if err != nil {
		return ProofSummary{}, fmt.Errorf("soundness accounting: %w", err)
	}
	for i := range proof.Digests {
		sb.ObservedFSDigestBits[i] = len(proof.Digests[i]) * 8
	}
	if err := validateProtocolSoundnessBudget(reportOpts, sb); err != nil {
		return ProofSummary{}, err
	}
	rhoEff := rho
	if rhoEff < 1 {
		rhoEff = 1
	}
	maskScale := theta * rhoEff
	wantMaskChunks := smallFieldMaskChunkCount(dQ, lvcsNCols)
	if maskScale <= 0 || geometry.MaskRowsCommitted <= 0 || geometry.MaskRowsCommitted%maskScale != 0 {
		return ProofSummary{}, fmt.Errorf(
			"strict mask geometry is not chunk-aligned: mask_rows=%d theta=%d rho=%d",
			geometry.MaskRowsCommitted, theta, rhoEff,
		)
	}
	gotMaskChunks := geometry.MaskRowsCommitted / maskScale
	if gotMaskChunks != wantMaskChunks {
		return ProofSummary{}, fmt.Errorf(
			"strict mask chunks=%d from PCS geometry, want ceil(dQ/L)+1=%d (dQ=%d L=%d)",
			gotMaskChunks, wantMaskChunks, dQ, lvcsNCols,
		)
	}
	actualNRows := geometry.WitnessRowsCommitted + geometry.MaskRowsCommitted
	if actualNRows <= 0 {
		return ProofSummary{}, fmt.Errorf("strict PCS geometry has no committed rows")
	}
	if proof.SmallField != nil && proof.SmallField.NRows != actualNRows {
		return ProofSummary{}, fmt.Errorf(
			"strict SmallField nrows=%d differs from PCS geometry=%d",
			proof.SmallField.NRows, actualNRows,
		)
	}
	// The live PCS geometry is authoritative once the expected Eq. (2)
	// chunk count has been checked. This keeps theorem work accounting tied
	// to the rows the prover actually committed.
	sb.NRows = actualNRows
	paperTranscript := buildPaperTranscriptReportLeaf(proof, q, paperTranscriptParams{
		Lambda:       reportOpts.Lambda,
		SaltBits:     reportOpts.SaltBits,
		DECSHashBits: decsHashBits,
		DECSTapeBits: decsTapeBits,
		RingDegree:   int(ringQ.N),
		X0Len:        x0Len,
		Eta:          eta,
		Ell:          ell,
		EllPrime:     ellPrime,
		Rho:          rho,
		Theta:        theta,
		DQ:           dQ,
		DDECS:        lvcsNCols + ell - 1,
	})
	finalizePaperTranscriptReport(&paperTranscript)
	return ProofSummary{
		PaperTranscriptBytes: paperTranscript.OptimizedBytes,
		ObservedFSDigestBits: sb.ObservedFSDigestBits,
		FSOutputBits:         wantFSOutputBits,
	}, nil
}
