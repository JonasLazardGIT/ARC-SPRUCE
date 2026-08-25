package piop

import (
	"fmt"
	"io"

	decs "arc-spruce.invalid/artifact/decs"
	swDomain "arc-spruce.invalid/artifact/internal/domain"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func rowOracleDegreeFloor(ringQ *ring.Ring, rows []lvcs.RowInput, ell int) int {
	if ringQ == nil || len(rows) == 0 {
		return 0
	}
	if ell < 0 {
		ell = 0
	}
	q := ringQ.Modulus[0]
	maxDeg := 0
	for _, row := range rows {
		deg := 0
		switch {
		case len(row.PolyCoeffs) > 0:
			deg = maxDegreeFromCoeffs(row.PolyCoeffs)
		case row.Poly != nil:
			deg = maxDegreeFromCoeffs(trimCoeffsCopy(row.Poly.Coeffs[0], q))
		default:
			if len(row.Head) > 0 {
				deg = len(row.Head) + ell - 1
			}
		}
		if deg > maxDeg {
			maxDeg = deg
		}
	}
	return maxDeg
}

func requiredExplicitPCSNColsForRows(ringQ *ring.Ring, rows []lvcs.RowInput, ell int) int {
	if ringQ == nil || len(rows) == 0 {
		return 0
	}
	maxDeg := rowOracleDegreeFloor(ringQ, rows, ell)
	required := maxDeg - ell + 1
	if required < 1 {
		required = 1
	}
	return required
}

// commitRows commits on a previously validated immutable domain and assigns
// the witness/mask oracle layout.
func commitRows(ringQ *ring.Ring, rows []lvcs.RowInput, ell int, decsParams decs.Params, witnessCount, maskOffset, maskCount int, prepared *swDomain.Prepared, ctx decs.CommitmentContext, phase decs.CommitPhaseRecorder, entropy io.Reader, execution ExecutionPolicy) (rootHash []byte, pk *lvcs.ProverKey, oracleLayout lvcs.OracleLayout, err error) {
	if ringQ == nil {
		err = fmt.Errorf("nil ring")
		return
	}
	if len(rows) == 0 {
		err = fmt.Errorf("no rows to commit")
		return
	}
	if prepared == nil {
		err = fmt.Errorf("missing prepared domain")
		return
	}
	opts := lvcs.CommitOptions{
		PhaseRecorder: phase,
		Entropy:       entropy,
	}
	if err = execution.Validate(); err != nil {
		return
	}
	opts.DecsWorkerCount = execution.decsWorkerCount()
	opts.DecsChunkLeaves = decs.DefaultLeafChunkLeaves
	oracleLayout.Witness = lvcs.LayoutSegment{Offset: 0, Count: witnessCount}
	oracleLayout.Mask = lvcs.LayoutSegment{Offset: maskOffset, Count: maskCount}
	rootHash, pk, err = lvcs.Commit(ringQ, rows, lvcs.CommitConfig{
		TailLength: ell,
		DECSParams: decsParams,
		Layout:     oracleLayout,
	}, prepared, ctx, opts)
	if err != nil {
		return
	}
	return
}
