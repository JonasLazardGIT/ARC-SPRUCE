package piop

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"

	"arc-spruce.invalid/artifact/internal/protocolid"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type intGenISISYLinearTermCache struct {
	Name       string
	Source     int
	Components int
	Compressed bool
	H          [][][][]uint64
}

type intGenISISYLinearMapCache struct {
	Lagrange [][]uint64
	Terms    []intGenISISYLinearTermCache
}

var intGenISISYLinearGlobalCache struct {
	sync.RWMutex
	key   [32]byte
	value *intGenISISYLinearMapCache
	ok    bool
}

func intGenISISPublicCoeffFromNTT(ringQ *ring.Ring, pNTT *ring.Poly, name string) ([]uint64, error) {
	if pNTT == nil {
		return nil, fmt.Errorf("nil %s", name)
	}
	coeff, err := coeffFromNTTPoly(ringQ, pNTT)
	if err != nil {
		return nil, fmt.Errorf("%s coeffs: %w", name, err)
	}
	return trimCoeffsCopy(coeff, ringQ.Modulus[0]), nil
}

func intGenISISNegacyclicWeight(multCoeff []uint64, outIdx, srcIdx, n int, q uint64) uint64 {
	if n <= 0 || outIdx < 0 || outIdx >= n || srcIdx < 0 || srcIdx >= n || len(multCoeff) == 0 {
		return 0
	}
	diff := outIdx - srcIdx
	if diff >= 0 {
		if diff >= len(multCoeff) {
			return 0
		}
		return multCoeff[diff] % q
	}
	idx := diff + n
	if idx >= len(multCoeff) {
		return 0
	}
	v := multCoeff[idx] % q
	if v == 0 {
		return 0
	}
	return q - v
}

func intGenISISLinearHForMultiplier(ringQ *ring.Ring, omega []uint64, lagrange [][]uint64, multCoeff []uint64, rowsPerPoly int, name string, requestedWorkers ...int) ([][][]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 || rowsPerPoly <= 0 {
		return nil, fmt.Errorf("invalid %s linear map omega=%d rowsPerPoly=%d", name, len(omega), rowsPerPoly)
	}
	ncols := len(omega)
	n := int(ringQ.N)
	if rowsPerPoly*ncols != n {
		return nil, fmt.Errorf("%s linear map rowsPerPoly*ncols=%d want ringN=%d", name, rowsPerPoly*ncols, n)
	}
	if len(lagrange) != ncols {
		return nil, fmt.Errorf("%s lagrange basis=%d want ncols=%d", name, len(lagrange), ncols)
	}
	q := ringQ.Modulus[0]
	out := make([][][]uint64, n)
	interpHead := func(head []uint64) []uint64 {
		acc := make([]uint64, ncols)
		for lane, weight := range head {
			if weight == 0 {
				continue
			}
			addScaledInto(acc, lagrange[lane], weight, q)
		}
		return trimPoly(acc, q)
	}
	workers := 1
	if len(requestedWorkers) > 0 && requestedWorkers[0] > 1 {
		workers = requestedWorkers[0]
	}
	if workers < 2 || n < 32 {
		head := make([]uint64, ncols)
		for outIdx := 0; outIdx < n; outIdx++ {
			out[outIdx] = make([][]uint64, rowsPerPoly)
			for srcBlock := 0; srcBlock < rowsPerPoly; srcBlock++ {
				for lane := 0; lane < ncols; lane++ {
					srcIdx := srcBlock*ncols + lane
					head[lane] = intGenISISNegacyclicWeight(multCoeff, outIdx, srcIdx, n, q)
				}
				out[outIdx][srcBlock] = interpHead(head)
			}
		}
		return out, nil
	}
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	chunk := (n + workers - 1) / workers
	for worker := 0; worker < workers; worker++ {
		start := worker * chunk
		end := start + chunk
		if end > n {
			end = n
		}
		go func(start, end int) {
			defer wg.Done()
			head := make([]uint64, ncols)
			for outIdx := start; outIdx < end; outIdx++ {
				out[outIdx] = make([][]uint64, rowsPerPoly)
				for srcBlock := 0; srcBlock < rowsPerPoly; srcBlock++ {
					for lane := 0; lane < ncols; lane++ {
						srcIdx := srcBlock*ncols + lane
						head[lane] = intGenISISNegacyclicWeight(multCoeff, outIdx, srcIdx, n, q)
					}
					out[outIdx][srcBlock] = interpHead(head)
				}
			}
		}(start, end)
	}
	wg.Wait()
	return out, nil
}

func intGenISISYLinearCacheKey(ringQ *ring.Ring, pub publicInputs, l *intGenISISShowingRowLayout, omega []uint64) ([32]byte, bool, error) {
	if ringQ == nil || l == nil || len(ringQ.Modulus) == 0 {
		return [32]byte{}, false, nil
	}
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticShowingLinearMap)
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("frame showing linear-map cache: %w", err)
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
	writePoly := func(p *ring.Poly) {
		if p == nil {
			writeU64(^uint64(0))
			return
		}
		writeInt(len(p.Coeffs))
		for i := range p.Coeffs {
			writeInt(len(p.Coeffs[i]))
			for _, v := range p.Coeffs[i] {
				writeU64(v)
			}
		}
	}
	writeU64(ringQ.Modulus[0])
	writeInt(int(ringQ.N))
	writeInt(len(omega))
	for _, v := range omega {
		writeU64(v)
	}
	writeInt(l.ViewRowsPerPoly)
	writeInt(l.MSECompressionLevel)
	writeInt(l.MViewStart)
	writeInt(l.MCompressedSourceRows)
	writeInt(l.SViewStart)
	writeInt(l.EViewStart)
	writeInt(l.MCarrierStart)
	writeInt(l.SCarrierStart)
	writeInt(l.ECarrierStart)
	writeInt(l.MCount)
	writeInt(l.SCount)
	writeInt(l.ECount)
	writeInt(len(pub.CM))
	for i := range pub.CM {
		writeInt(len(pub.CM[i]))
		for j := range pub.CM[i] {
			writePoly(pub.CM[i][j])
		}
	}
	writeInt(len(pub.AS))
	for i := range pub.AS {
		writeInt(len(pub.AS[i]))
		for j := range pub.AS[i] {
			writePoly(pub.AS[i][j])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, true, nil
}

func loadIntGenISISYLinearGlobalCache(key [32]byte) (*intGenISISYLinearMapCache, bool) {
	intGenISISYLinearGlobalCache.RLock()
	defer intGenISISYLinearGlobalCache.RUnlock()
	if intGenISISYLinearGlobalCache.ok && intGenISISYLinearGlobalCache.key == key && intGenISISYLinearGlobalCache.value != nil {
		return intGenISISYLinearGlobalCache.value, true
	}
	return nil, false
}

func storeIntGenISISYLinearGlobalCache(key [32]byte, value *intGenISISYLinearMapCache) {
	if value == nil {
		return
	}
	intGenISISYLinearGlobalCache.Lock()
	intGenISISYLinearGlobalCache.key = key
	intGenISISYLinearGlobalCache.value = value
	intGenISISYLinearGlobalCache.ok = true
	intGenISISYLinearGlobalCache.Unlock()
}

func newIntGenISISYLinearMapCache(ringQ *ring.Ring, pub publicInputs, l *intGenISISShowingRowLayout, omega []uint64, requestedWorkers ...int) (*intGenISISYLinearMapCache, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if l == nil {
		return nil, fmt.Errorf("missing IntGenISIS showing layout")
	}
	cacheKey, cacheable, err := intGenISISYLinearCacheKey(ringQ, pub, l, omega)
	if err != nil {
		return nil, err
	}
	if cacheable {
		if cached, ok := loadIntGenISISYLinearGlobalCache(cacheKey); ok {
			return cached, nil
		}
	}
	lagrange, err := buildLagrangeBasisCoeffs(omega, ringQ.Modulus[0])
	if err != nil {
		return nil, fmt.Errorf("y linear lagrange basis: %w", err)
	}
	compressed := l.MSECompressionLevel > 0
	buildTerm := func(name string, source, components int, publicNTT []*ring.Poly) (intGenISISYLinearTermCache, error) {
		if source < 0 || components <= 0 || len(publicNTT) != components {
			return intGenISISYLinearTermCache{}, fmt.Errorf("invalid %s Y-linear term source=%d components=%d public=%d", name, source, components, len(publicNTT))
		}
		h := make([][][][]uint64, components)
		for comp := 0; comp < components; comp++ {
			coeff, err := intGenISISPublicCoeffFromNTT(ringQ, publicNTT[comp], fmt.Sprintf("%s[%d]", name, comp))
			if err != nil {
				return intGenISISYLinearTermCache{}, err
			}
			h[comp], err = intGenISISLinearHForMultiplier(ringQ, omega, lagrange, coeff, l.ViewRowsPerPoly, fmt.Sprintf("%s[%d]", name, comp), requestedWorkers...)
			if err != nil {
				return intGenISISYLinearTermCache{}, err
			}
		}
		return intGenISISYLinearTermCache{Name: name, Source: source, Components: components, Compressed: compressed, H: h}, nil
	}
	mSource := l.MViewStart
	sSource := l.SViewStart
	eSource := l.EViewStart
	if compressed {
		mSource = l.MCarrierStart
		sSource = l.SCarrierStart
		eSource = l.ECarrierStart
	}
	if len(pub.CM) != 1 || len(pub.CM[0]) != l.MCount {
		return nil, fmt.Errorf("c_m dimensions mismatch")
	}
	if len(pub.AS) != 1 || len(pub.AS[0]) != l.SCount {
		return nil, fmt.Errorf("a_s dimensions mismatch")
	}
	identity := ringQ.NewPoly()
	identity.Coeffs[0][0] = 1
	ringQ.NTT(identity, identity)
	mTerm, err := buildTerm("M", mSource, l.MCount, pub.CM[0])
	if err != nil {
		return nil, err
	}
	sTerm, err := buildTerm("s", sSource, l.SCount, pub.AS[0])
	if err != nil {
		return nil, err
	}
	eTerm, err := buildTerm("e", eSource, l.ECount, []*ring.Poly{identity})
	if err != nil {
		return nil, err
	}
	out := &intGenISISYLinearMapCache{
		Lagrange: lagrange,
		Terms:    []intGenISISYLinearTermCache{mTerm, sTerm, eTerm},
	}
	if cacheable {
		storeIntGenISISYLinearGlobalCache(cacheKey, out)
	}
	return out, nil
}
