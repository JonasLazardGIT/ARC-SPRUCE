package piop

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"

	"arc-spruce.invalid/artifact/internal/protocolid"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// transformBridgeBasisCache holds the public linear-map data used by both the
// showing and pre-sign transform-bridge replay paths.
type transformBridgeBasisCache struct {
	LagrangeBasis     [][]uint64
	TransformH        [][]uint64
	TransformHEval    [][]uint64
	TransformHAtOmega [][]uint64
	BlockFactors      [][]uint64
}

type transformBridgeBasisGlobalEntry struct {
	key   [32]byte
	value *transformBridgeBasisCache
	ok    bool
}

var transformBridgeBasisGlobalCache = struct {
	sync.Mutex
	next    int
	entries [4]transformBridgeBasisGlobalEntry
}{}

func transformBridgeBasisCacheKey(ringQ *ring.Ring, omega []uint64, outputCount, sourceBlocks int) ([32]byte, error) {
	if ringQ == nil || len(ringQ.Modulus) == 0 {
		return [32]byte{}, fmt.Errorf("transform bridge: nil or empty ring")
	}
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticTransformBridge)
	if err != nil {
		return [32]byte{}, fmt.Errorf("frame transform-bridge cache: %w", err)
	}
	_, _ = h.Write(frame)
	var buf [8]byte
	writeU64 := func(v uint64) {
		binary.LittleEndian.PutUint64(buf[:], v)
		_, _ = h.Write(buf[:])
	}
	writeInt := func(v int) {
		writeU64(uint64(v))
	}
	writeU64(ringQ.Modulus[0])
	writeInt(int(ringQ.N))
	writeInt(outputCount)
	writeInt(sourceBlocks)
	writeInt(len(omega))
	for _, v := range omega {
		writeU64(v)
	}
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key, nil
}

func loadTransformBridgeBasisGlobalCache(key [32]byte) (*transformBridgeBasisCache, bool) {
	transformBridgeBasisGlobalCache.Lock()
	defer transformBridgeBasisGlobalCache.Unlock()
	for i := range transformBridgeBasisGlobalCache.entries {
		entry := &transformBridgeBasisGlobalCache.entries[i]
		if entry.ok && entry.key == key {
			return entry.value, true
		}
	}
	return nil, false
}

func storeTransformBridgeBasisGlobalCache(key [32]byte, value *transformBridgeBasisCache) {
	if value == nil {
		return
	}
	transformBridgeBasisGlobalCache.Lock()
	defer transformBridgeBasisGlobalCache.Unlock()
	idx := transformBridgeBasisGlobalCache.next % len(transformBridgeBasisGlobalCache.entries)
	transformBridgeBasisGlobalCache.entries[idx] = transformBridgeBasisGlobalEntry{
		key:   key,
		value: value,
		ok:    true,
	}
	transformBridgeBasisGlobalCache.next = (idx + 1) % len(transformBridgeBasisGlobalCache.entries)
}

func buildTransformHAtOmega(transformH [][]uint64, omega []uint64, q uint64) [][]uint64 {
	out := make([][]uint64, len(transformH))
	for i := range transformH {
		row := make([]uint64, len(omega))
		for j, x := range omega {
			row[j] = evalPoly(transformH[i], x%q, q) % q
		}
		out[i] = row
	}
	return out
}

// newTransformBridgeBasisCache derives the fixed public basis used by the
// transform bridges:
// - the Lagrange basis on Ω,
// - the exact NTT-matrix H rows,
// - the evaluation-form H rows used by non-sign bridges,
// - and the per-block scaling factors used by signature bridges.
func newTransformBridgeBasisCache(ringQ *ring.Ring, omega []uint64, outputCount int, sourceBlocks int) (*transformBridgeBasisCache, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega")
	}
	if outputCount <= 0 {
		return nil, fmt.Errorf("invalid H row count=%d", outputCount)
	}
	if outputCount > int(ringQ.N) {
		return nil, fmt.Errorf("h row count=%d exceeds ring dimension %d", outputCount, ringQ.N)
	}
	if sourceBlocks <= 0 {
		return nil, fmt.Errorf("invalid source blocks=%d", sourceBlocks)
	}
	key, err := transformBridgeBasisCacheKey(ringQ, omega, outputCount, sourceBlocks)
	if err != nil {
		return nil, err
	}
	if cached, ok := loadTransformBridgeBasisGlobalCache(key); ok {
		return cached, nil
	}
	ncols := len(omega)
	lagrangeBasis, err := buildLagrangeBasisCoeffs(omega, ringQ.Modulus[0])
	if err != nil {
		return nil, fmt.Errorf("lagrange basis: %w", err)
	}
	transformH, blockFactors, err := buildTransformBridgeHFromNTTMatrix(ringQ, omega, outputCount, sourceBlocks)
	if err != nil {
		return nil, err
	}
	transformHEval := transformH
	if len(transformHEval) > ncols {
		transformHEval = transformHEval[:ncols]
	}
	out := &transformBridgeBasisCache{
		LagrangeBasis:     lagrangeBasis,
		TransformH:        transformH,
		TransformHEval:    transformHEval,
		TransformHAtOmega: buildTransformHAtOmega(transformH, omega, ringQ.Modulus[0]),
		BlockFactors:      blockFactors,
	}
	storeTransformBridgeBasisGlobalCache(key, out)
	return out, nil
}

// buildTransformBridgeHFromNTTMatrix builds H rows directly from the NTT
// matrix entries H_{t,k} = NTT(e_k)[t] for k in [0,|Ω|). This maps the
// coefficient-slot surface used by the explicit-domain rows to the exact NTT
// outputs consumed by the replay equations.
func buildTransformBridgeHFromNTTMatrix(ringQ *ring.Ring, omega []uint64, outputCount int, sourceBlocks int) ([][]uint64, [][]uint64, error) {
	if ringQ == nil {
		return nil, nil, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 {
		return nil, nil, fmt.Errorf("empty omega")
	}
	if outputCount <= 0 {
		return nil, nil, fmt.Errorf("invalid H row count=%d", outputCount)
	}
	if outputCount > int(ringQ.N) {
		return nil, nil, fmt.Errorf("h row count=%d exceeds ring dimension %d", outputCount, ringQ.N)
	}
	ncols := len(omega)
	q := ringQ.Modulus[0]
	if outputCount%ncols != 0 {
		return nil, nil, fmt.Errorf("h row count=%d not divisible by ncols=%d", outputCount, ncols)
	}
	if sourceBlocks <= 0 || sourceBlocks*ncols > int(ringQ.N) {
		return nil, nil, fmt.Errorf("invalid source blocks=%d for ncols=%d ringN=%d", sourceBlocks, ncols, ringQ.N)
	}
	weights := make([][]uint64, outputCount)
	for t := 0; t < outputCount; t++ {
		weights[t] = make([]uint64, ncols)
	}
	for k := 0; k < ncols; k++ {
		basis := ringQ.NewPoly()
		basis.Coeffs[0][k] = 1
		ntt := ringQ.NewPoly()
		ringQ.NTT(basis, ntt)
		for t := 0; t < outputCount; t++ {
			weights[t][k] = ntt.Coeffs[0][t] % q
		}
	}

	hCoeffs := make([][]uint64, outputCount)
	blockFactors := make([][]uint64, outputCount)
	blockWeights := make([][]uint64, sourceBlocks)
	for b := 0; b < sourceBlocks; b++ {
		basis := ringQ.NewPoly()
		basis.Coeffs[0][b*ncols] = 1
		ntt := ringQ.NewPoly()
		ringQ.NTT(basis, ntt)
		vec := make([]uint64, outputCount)
		for t := 0; t < outputCount; t++ {
			vec[t] = ntt.Coeffs[0][t] % q
		}
		blockWeights[b] = vec
	}
	for t := 0; t < outputCount; t++ {
		hCoeffs[t] = interpolate(omega, weights[t], q)
		w0 := weights[t][0] % q
		if w0 == 0 {
			return nil, nil, fmt.Errorf("ntt matrix weight zero at t=%d,k=0", t)
		}
		blockFactors[t] = make([]uint64, sourceBlocks)
		for b := 0; b < sourceBlocks; b++ {
			wb := blockWeights[b][t] % q
			blockFactors[t][b] = modMul(wb, modInv(w0, q), q)
		}
	}
	return hCoeffs, blockFactors, nil
}
