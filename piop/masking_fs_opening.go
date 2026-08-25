package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
	lvcs "arc-spruce.invalid/artifact/lvcs"
)

func finalizeMaskFSTailOpening(args *maskFSArgs, out *maskFSOutput, initial maskFSInitialization) error {
	tailStart := args.ncols + args.ell
	tailDomainSize := int(initial.ringQ.N)
	if initial.domainPoints != nil {
		tailDomainSize = len(initial.domainPoints)
	}
	tailLen := tailDomainSize - tailStart
	if tailLen < args.ell {
		return fmt.Errorf("insufficient tail: tailLen=%d ell=%d", tailLen, args.ell)
	}

	transcript := smallFieldRound4DirectPayloads(initial.proof)
	if initial.proof.SmallField != nil {
		metadata, err := smallFieldTranscriptBytes(initial.proof.SmallField)
		if err != nil {
			return err
		}
		transcript = append(transcript, metadata)
	}
	round, err := fsRound(initial.fs, initial.proof, 3, protocolid.PurposeTailChallenge, transcript...)
	if err != nil {
		return fmt.Errorf("derive Fiat-Shamir round 4: %w", err)
	}
	tailIndices, err := sampleDistinctIndices(tailStart, tailLen, args.ell, round.RNG)
	if err != nil {
		return fmt.Errorf("sample tail challenges: %w", err)
	}
	initial.proof.Tail = append([]int(nil), tailIndices...)

	opening, err := lvcs.Open(args.PK, tailIndices)
	if err != nil {
		return fmt.Errorf("open main positional rows: %w", err)
	}
	initial.proof.PCSOpening = cloneDECSOpening(opening.DECSOpen)
	initial.proof.PCSOpening.R = len(args.rowInputs)
	initial.proof.PCSOpening.Eta = args.decsParams.Eta
	if initial.proof.SmallField == nil {
		return fmt.Errorf("missing smallfield metadata before opening compression")
	}
	if err := applySmallFieldPCSOpeningCompression(
		initial.proof.PCSOpening, out.coeffMatrix,
		initial.proof.SmallField.POmitCols, args.q,
		initial.opts.ExecutionPolicy.semanticWorkerCount(),
	); err != nil {
		return err
	}
	omitAllPCSOpeningMvals(initial.proof.PCSOpening)
	initial.proof.PCSOpening.MOmitCols = nil
	if err := packProofDECSOpening(initial.proof.PCSOpening, initial.opts, args.q); err != nil {
		return fmt.Errorf("pack DECS opening: %w", err)
	}
	return nil
}
