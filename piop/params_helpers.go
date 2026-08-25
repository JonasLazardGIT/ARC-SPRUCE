package piop

import (
	"encoding/binary"
	"fmt"
	"sync"

	swDomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/protocolid"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"

	"github.com/tuneinsight/lattigo/v4/ring"
	"golang.org/x/crypto/sha3"
)

// domainMode controls how the PCS/PIOP evaluation domain is derived.
// The retained protocol supports only explicit public-domain evaluation.
type domainMode uint8

const (
	domainModeExplicit domainMode = iota
)

// deriveExplicitDomain builds the public evaluation domain E={e_0,...,e_{N-1}}
// and returns:
//   - omega = Ω = E[:ncols]
//   - domainPoints = E
func deriveExplicitDomain(identity protocolid.Binding, q uint64, nLeaves, ncols, ell int) (omega []uint64, domainPoints []uint64, err error) {
	if q == 0 {
		return nil, nil, fmt.Errorf("invalid modulus q=0")
	}
	if ncols <= 0 {
		return nil, nil, fmt.Errorf("invalid ncols %d", ncols)
	}
	if ell < 0 {
		return nil, nil, fmt.Errorf("invalid ell %d", ell)
	}
	if nLeaves <= 0 {
		return nil, nil, fmt.Errorf("invalid nLeaves %d", nLeaves)
	}
	prepared, err := swDomain.SamplePrepared(swDomain.Binding{
		Q:         q,
		NLeaves:   nLeaves,
		OmegaSize: ncols,
		Ell:       ell,
	}, identity, nil)
	if err != nil {
		return nil, nil, err
	}
	domainPoints = prepared.CopyPoints()
	return append([]uint64(nil), domainPoints[:ncols]...), domainPoints, nil
}

const (
	stableBBTranWitnessNLeaves = 4096
	stableBBTranWitnessEll     = 18
)

func resolveProofRingDegree(requested int, defaultN int) (int, error) {
	if defaultN != 1024 {
		return 0, fmt.Errorf("unsupported parameter ring degree %d (retained protocol requires 1024)", defaultN)
	}
	if requested != retainedRingDegree {
		return 0, fmt.Errorf("unsupported ring degree %d (retained protocol requires 1024)", requested)
	}
	return retainedRingDegree, nil
}

func loadParamsRingForOpts(opts proofConfig) (*ring.Ring, error) {
	par, err := ntruartifact.LoadDefaultParams()
	if err != nil {
		return nil, fmt.Errorf("load params: %w", err)
	}
	n, err := resolveProofRingDegree(opts.RingDegree, par.N)
	if err != nil {
		return nil, err
	}
	ringQ, err := ring.NewRing(n, []uint64{par.Q})
	if err != nil {
		return nil, fmt.Errorf("ring.NewRing: %w", err)
	}
	return ringQ, nil
}

func validateProofRingDegree(proof *Proof, ringDegree int) error {
	if proof == nil {
		return fmt.Errorf("nil proof")
	}
	if ringDegree != retainedRingDegree {
		return fmt.Errorf("unsupported verifier ring degree %d", ringDegree)
	}
	if proof.RingDegree != ringDegree {
		return fmt.Errorf("proof ring_degree=%d does not match verifier ring degree %d", proof.RingDegree, ringDegree)
	}
	if proof.rowLayout.RingDegree != ringDegree {
		return fmt.Errorf("row layout ring_degree=%d does not match verifier ring degree %d", proof.rowLayout.RingDegree, ringDegree)
	}
	return nil
}

func deriveWitnessOmega(identity protocolid.Binding, q uint64, witnessNCols int) ([]uint64, error) {
	omegaWitness, _, err := deriveExplicitDomain(identity, q, stableBBTranWitnessNLeaves, witnessNCols, stableBBTranWitnessEll)
	if err != nil {
		return nil, err
	}
	if len(omegaWitness) < witnessNCols {
		return nil, fmt.Errorf("derived stable witness omega len=%d < witness ncols=%d", len(omegaWitness), witnessNCols)
	}
	return append([]uint64(nil), omegaWitness[:witnessNCols]...), nil
}

// DeriveWitnessOmega returns the fixed witness domain for a validated retained
// profile. The only supported credential relation is BB-tran.
func DeriveWitnessOmega(config ProfileConfig, q uint64) ([]uint64, error) {
	opts := config.options
	if err := validateProfileConfig(opts); err != nil {
		return nil, err
	}
	identity, err := opts.protocolBinding()
	if err != nil {
		return nil, err
	}
	return deriveWitnessOmega(identity, q, opts.NCols)
}

func sampleUniformModDeterministic(xof sha3.ShakeHash, q uint64) (uint64, error) {
	if q == 0 {
		return 0, fmt.Errorf("q must be > 0")
	}
	max := ^uint64(0)
	limit := max - (max % q)
	var buf [8]byte
	for {
		if _, err := xof.Read(buf[:]); err != nil {
			return 0, err
		}
		x := binary.LittleEndian.Uint64(buf[:])
		if x < limit {
			return x % q, nil
		}
	}
}

func prepareExplicitDomainWithWitnessPrefix(identity protocolid.Binding, q uint64, nLeaves, witnessNCols, lvcsNCols, ell int, witnessOmega []uint64) (*swDomain.Prepared, error) {
	if witnessNCols <= 0 {
		return nil, fmt.Errorf("invalid witness ncols %d", witnessNCols)
	}
	if lvcsNCols <= 0 {
		return nil, fmt.Errorf("invalid lvcs ncols %d", lvcsNCols)
	}
	if lvcsNCols < witnessNCols {
		return nil, fmt.Errorf("invalid lvcs ncols %d < witness ncols %d", lvcsNCols, witnessNCols)
	}
	if len(witnessOmega) != witnessNCols {
		return nil, fmt.Errorf("witness omega len=%d want %d", len(witnessOmega), witnessNCols)
	}
	prefixLen := lvcsNCols + ell
	prefix := make([]uint64, 0, prefixLen)
	seen := make(map[uint64]struct{}, prefixLen)
	for i, v := range witnessOmega {
		v %= q
		if _, dup := seen[v]; dup {
			return nil, fmt.Errorf("duplicate witness omega value %d at index %d", v, i)
		}
		seen[v] = struct{}{}
		prefix = append(prefix, v)
	}
	xof := sha3.NewShake256()
	// Keep the full witness+mask prefix stable across NLeaves. Varying NLeaves
	// should only extend the tail of E, not change the witness embedding.
	prefixFrame, err := protocolid.Frame(protocolid.ComponentEvaluation, protocolid.PurposeLayout, identity)
	if err != nil {
		return nil, fmt.Errorf("frame evaluation-domain prefix: %w", err)
	}
	if identity.HasRound {
		return nil, fmt.Errorf("evaluation-domain prefix must not bind a round")
	}
	_, _ = xof.Write(prefixFrame)
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], q)
	_, _ = xof.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(witnessNCols))
	_, _ = xof.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(lvcsNCols))
	_, _ = xof.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(ell))
	_, _ = xof.Write(buf[:])
	for _, v := range witnessOmega {
		binary.LittleEndian.PutUint64(buf[:], v%q)
		_, _ = xof.Write(buf[:])
	}
	for len(prefix) < prefixLen {
		v, err := sampleUniformModDeterministic(xof, q)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		prefix = append(prefix, v)
	}
	prepared, err := swDomain.SamplePreparedWithPrefix(swDomain.Binding{
		Q:         q,
		NLeaves:   nLeaves,
		OmegaSize: lvcsNCols,
		Ell:       ell,
	}, identity, prefix, nil)
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

// prepareRetainedDomain derives the ordered explicit domain once
// and retains its validated, immutable representation for all proving layers.
// The BBTran prefix construction and SHAKE transcript are identical to the
// slice-returning wrapper above.
func prepareRetainedDomain(identity protocolid.Binding, q uint64, nLeaves, witnessNCols, lvcsNCols, ell int) (*swDomain.Prepared, []uint64, error) {
	if identity.HasRound {
		return nil, nil, fmt.Errorf("evaluation domain must not bind a round")
	}
	key := explicitDomainCacheKey{
		identity: identity,
		q:        q, nLeaves: nLeaves, witnessNCols: witnessNCols,
		lvcsNCols: lvcsNCols, ell: ell,
	}
	entry, cached := loadOrReserveExplicitDomain(key)
	if cached {
		<-entry.ready
		return entry.prepared, append([]uint64(nil), entry.witnessOmega...), entry.err
	}
	if entry == nil {
		return buildRetainedDomain(identity, q, nLeaves, witnessNCols, lvcsNCols, ell)
	}
	prepared, witnessOmega, err := buildRetainedDomain(identity, q, nLeaves, witnessNCols, lvcsNCols, ell)
	finishExplicitDomain(key, entry, prepared, witnessOmega, err)
	return prepared, append([]uint64(nil), witnessOmega...), err
}

const explicitDomainCacheMaxBytes = 128 << 20

type explicitDomainCacheKey struct {
	identity                              protocolid.Binding
	q                                     uint64
	nLeaves, witnessNCols, lvcsNCols, ell int
}

type explicitDomainCacheEntry struct {
	ready        chan struct{}
	prepared     *swDomain.Prepared
	witnessOmega []uint64
	err          error
	bytes        int
}

var explicitDomainCache = struct {
	sync.Mutex
	entries map[explicitDomainCacheKey]*explicitDomainCacheEntry
	bytes   int
}{entries: make(map[explicitDomainCacheKey]*explicitDomainCacheEntry)}

func loadOrReserveExplicitDomain(key explicitDomainCacheKey) (*explicitDomainCacheEntry, bool) {
	explicitDomainCache.Lock()
	defer explicitDomainCache.Unlock()
	if entry := explicitDomainCache.entries[key]; entry != nil {
		return entry, true
	}
	if key.nLeaves <= 0 || uint64(key.nLeaves) > uint64(explicitDomainCacheMaxBytes/8) {
		return nil, false
	}
	bytes := key.nLeaves * 8
	if bytes > explicitDomainCacheMaxBytes-explicitDomainCache.bytes {
		return nil, false
	}
	entry := &explicitDomainCacheEntry{ready: make(chan struct{}), bytes: bytes}
	explicitDomainCache.entries[key] = entry
	explicitDomainCache.bytes += bytes
	return entry, false
}

func finishExplicitDomain(key explicitDomainCacheKey, entry *explicitDomainCacheEntry, prepared *swDomain.Prepared, witnessOmega []uint64, err error) {
	explicitDomainCache.Lock()
	entry.prepared = prepared
	entry.witnessOmega = append([]uint64(nil), witnessOmega...)
	entry.err = err
	if err != nil {
		delete(explicitDomainCache.entries, key)
		explicitDomainCache.bytes -= entry.bytes
	}
	close(entry.ready)
	explicitDomainCache.Unlock()
}

func buildRetainedDomain(identity protocolid.Binding, q uint64, nLeaves, witnessNCols, lvcsNCols, ell int) (*swDomain.Prepared, []uint64, error) {
	witnessOmega, err := deriveWitnessOmega(identity, q, witnessNCols)
	if err != nil {
		return nil, nil, err
	}
	prepared, err := prepareExplicitDomainWithWitnessPrefix(identity, q, nLeaves, witnessNCols, lvcsNCols, ell, witnessOmega)
	if err != nil {
		return nil, nil, err
	}
	return prepared, witnessOmega, nil
}

func loadParamsAndOmega(opts proofConfig) (*ring.Ring, []uint64, int, error) {
	ringQ, err := loadParamsRingForOpts(opts)
	if err != nil {
		return nil, nil, 0, err
	}
	q := ringQ.Modulus[0]
	sWitness := opts.NCols
	if sWitness <= 0 {
		return nil, nil, 0, fmt.Errorf("invalid witness ncols=%d", sWitness)
	}
	pcsNCols := opts.LVCSNCols
	ncols := pcsNCols
	if ncols <= 0 {
		return nil, nil, 0, fmt.Errorf("invalid lvcs ncols=%d", ncols)
	}
	if ncols < sWitness {
		return nil, nil, 0, fmt.Errorf("invalid lvcs ncols=%d (must be >= witness ncols=%d)", ncols, sWitness)
	}
	nLeaves := opts.NLeaves
	if nLeaves <= 0 {
		return nil, nil, 0, fmt.Errorf("invalid nleaves=%d", nLeaves)
	}
	ell := opts.Ell
	if ell <= 0 {
		return nil, nil, 0, fmt.Errorf("invalid ell=%d", ell)
	}
	if ncols+ell > nLeaves {
		return nil, nil, 0, fmt.Errorf("explicit domain: need lvcsNCols+ell <= nleaves (lvcsNCols=%d, ell=%d, nleaves=%d)", ncols, ell, nLeaves)
	}
	identity, derr := opts.protocolBinding()
	if derr != nil {
		return nil, nil, 0, derr
	}
	prepared, _, derr := prepareRetainedDomain(identity, q, nLeaves, sWitness, ncols, ell)
	if derr != nil {
		return nil, nil, 0, fmt.Errorf("explicit domain: %w", derr)
	}
	omega := prepared.CopyRange(0, ncols)
	if err := checkOmega(omega, q); err != nil {
		return nil, nil, 0, fmt.Errorf("invalid omega: %w", err)
	}
	return ringQ, omega, ncols, nil
}
