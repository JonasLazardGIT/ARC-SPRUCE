package domain

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

const maxDistinctBitsetBytes = 8 << 20

// shakeReadBufferBytes amortizes SHAKE squeezes while remaining small next to
// even the smallest maintained explicit domain. It is deliberately a multiple
// of eight: callers consume the stream as little-endian uint64 words, so a
// refill can never strand or discard a partial word.
const shakeReadBufferBytes = 4 << 10

// bufferedShakeReader is an exact-stream reader. A refill may squeeze ahead of
// the caller, but every unread byte remains owned by the reader and is consumed
// before the next refill. Consequently batching changes neither the uint64
// stream nor rejection-sampling decisions.
//
// Keep this concrete rather than hiding SHAKE behind io.Reader in the hot word
// path. Besides enabling the standard library's selected SHA3 backend, that
// prevents the per-word [8]byte scratch from escaping through an interface.
type bufferedShakeReader struct {
	xof *sha3.SHAKE
	buf [shakeReadBufferBytes]byte
	off int
	n   int
}

func newBufferedShakeReader(xof *sha3.SHAKE) *bufferedShakeReader {
	return &bufferedShakeReader{xof: xof}
}

func (r *bufferedShakeReader) nextU64() (uint64, error) {
	if r == nil || r.xof == nil {
		return 0, errors.New("nil SHAKE reader")
	}
	if r.n-r.off < 8 {
		// off and n remain eight-byte aligned because this type has no byte-wise
		// read API. Fail closed if that invariant is ever broken.
		if r.off != r.n {
			return 0, errors.New("buffered SHAKE reader has a partial uint64")
		}
		if _, err := io.ReadFull(r.xof, r.buf[:]); err != nil {
			return 0, err
		}
		r.off = 0
		r.n = len(r.buf)
	}
	value := binary.LittleEndian.Uint64(r.buf[r.off : r.off+8])
	r.off += 8
	return value, nil
}

// Binding is the public structural identity of an explicit evaluation domain.
// It deliberately contains no seed or mutable point storage.
type Binding struct {
	Q         uint64
	NLeaves   int
	OmegaSize int
	Ell       int
}

// Validate checks the structural requirements shared by sampled and imported
// explicit domains.
func (b Binding) Validate() error {
	if b.Q == 0 {
		return errors.New("q must be > 0")
	}
	if b.NLeaves <= 0 {
		return fmt.Errorf("nLeaves must be > 0 (got %d)", b.NLeaves)
	}
	if b.OmegaSize <= 0 {
		return fmt.Errorf("s must be > 0 (got %d)", b.OmegaSize)
	}
	if b.Ell < 0 {
		return fmt.Errorf("ell must be >= 0 (got %d)", b.Ell)
	}
	if b.Ell >= b.NLeaves || b.OmegaSize >= b.NLeaves-b.Ell {
		return fmt.Errorf("need s+ell < nLeaves (got s=%d, ell=%d, nLeaves=%d)", b.OmegaSize, b.Ell, b.NLeaves)
	}
	if uint64(b.NLeaves) >= b.Q {
		return fmt.Errorf("need nLeaves < q to sample distinct points (got nLeaves=%d, q=%d)", b.NLeaves, b.Q)
	}
	return nil
}

// Prepared is an immutable, validated explicit evaluation domain. Its backing
// point slice is never returned to callers; consumers may index it or request
// an owned copy. This makes validation reusable across protocol layers without
// trusting caller-owned mutable slices.
type Prepared struct {
	binding  Binding
	identity protocolid.Binding
	points   []uint64
}

// SamplePrepared samples an explicit domain with the protocol's fixed
// transcript and point-consumption order.
func SamplePrepared(binding Binding, identity protocolid.Binding, seed []byte) (*Prepared, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	xof, err := newSamplingXOF(binding, identity, samplingModeComplete, nil, seed)
	if err != nil {
		return nil, err
	}
	points, err := sampleDistinctSuffix(newBufferedShakeReader(xof), binding.Q, binding.NLeaves, nil)
	if err != nil {
		return nil, err
	}
	return &Prepared{binding: binding, identity: identity, points: points}, nil
}

// SamplePreparedWithPrefix fixes the first OmegaSize+Ell points before
// sampling the remaining ordered points from the prefixed protocol domain.
func SamplePreparedWithPrefix(binding Binding, identity protocolid.Binding, prefix []uint64, seed []byte) (*Prepared, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	if err := validateEvaluationIdentity(identity); err != nil {
		return nil, err
	}
	wantPrefix := binding.OmegaSize + binding.Ell
	if len(prefix) != wantPrefix {
		return nil, fmt.Errorf("prefix length must equal s+ell (got %d, want %d)", len(prefix), wantPrefix)
	}
	normalized := make([]uint64, len(prefix))
	set := newDistinctSet(binding.Q, binding.NLeaves)
	for i, value := range prefix {
		if value >= binding.Q {
			return nil, fmt.Errorf("prefix[%d]=%d is outside the field (q=%d)", i, value, binding.Q)
		}
		if !set.add(value) {
			return nil, fmt.Errorf("prefix has duplicate element %d (at index %d)", value, i)
		}
		normalized[i] = value
	}

	xof, err := newSamplingXOF(binding, identity, samplingModePrefixed, normalized, seed)
	if err != nil {
		return nil, err
	}

	points := make([]uint64, 0, binding.NLeaves)
	points = append(points, normalized...)
	stream := newBufferedShakeReader(xof)
	for len(points) < binding.NLeaves {
		value, err := sampleUniformMod(stream, binding.Q)
		if err != nil {
			return nil, err
		}
		if !set.add(value) {
			continue
		}
		points = append(points, value)
	}
	return &Prepared{binding: binding, identity: identity, points: points}, nil
}

// Binding returns the immutable domain's structural binding by value.
func (p *Prepared) Binding() Binding {
	if p == nil {
		return Binding{}
	}
	return p.binding
}

// Identity returns the complete immutable protocol identity of the domain.
func (p *Prepared) Identity() protocolid.Binding {
	if p == nil {
		return protocolid.Binding{}
	}
	return p.identity
}

// Len returns the number of ordered evaluation points.
func (p *Prepared) Len() int {
	if p == nil {
		return 0
	}
	return len(p.points)
}

// At returns the point at index i. It panics on an invalid index in the same
// way as direct slice indexing.
func (p *Prepared) At(i int) uint64 { return p.points[i] }

// CopyPoints returns an independently owned copy of the complete domain.
func (p *Prepared) CopyPoints() []uint64 {
	if p == nil {
		return nil
	}
	return append([]uint64(nil), p.points...)
}

// CopyRange returns an independently owned copy of [start,end).
func (p *Prepared) CopyRange(start, end int) []uint64 {
	if p == nil {
		return nil
	}
	return append([]uint64(nil), p.points[start:end]...)
}

// ValidateBinding fails closed when a prepared domain is reused for a
// different public structure.
func (p *Prepared) ValidateBinding(binding Binding) error {
	if p == nil {
		return errors.New("nil prepared domain")
	}
	if err := binding.Validate(); err != nil {
		return err
	}
	if p.binding != binding {
		return fmt.Errorf("prepared domain binding mismatch: got %+v want %+v", p.binding, binding)
	}
	return nil
}

// ValidateIdentity fails closed when a prepared domain is reused across
// profiles, phases, relations, or layouts.
func (p *Prepared) ValidateIdentity(identity protocolid.Binding) error {
	if p == nil {
		return errors.New("nil prepared domain")
	}
	if err := validateEvaluationIdentity(identity); err != nil {
		return err
	}
	if p.identity != identity {
		return fmt.Errorf("prepared domain identity mismatch")
	}
	return nil
}

const (
	samplingModeComplete byte = iota
	samplingModePrefixed
)

func validateEvaluationIdentity(identity protocolid.Binding) error {
	if err := identity.Validate(); err != nil {
		return fmt.Errorf("domain identity: %w", err)
	}
	if identity.HasRound {
		return fmt.Errorf("domain identity: evaluation domain must not be round-specific")
	}
	return nil
}

func newSamplingXOF(binding Binding, identity protocolid.Binding, mode byte, prefix []uint64, seed []byte) (*sha3.SHAKE, error) {
	if err := validateEvaluationIdentity(identity); err != nil {
		return nil, err
	}
	if mode != samplingModeComplete && mode != samplingModePrefixed {
		return nil, fmt.Errorf("unsupported evaluation-domain sampling mode %d", mode)
	}
	if uint64(len(prefix)) > uint64(^uint32(0)) || uint64(len(seed)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("evaluation-domain input exceeds canonical framing limit")
	}
	frame, err := protocolid.Frame(protocolid.ComponentEvaluation, protocolid.PurposeParameters, identity)
	if err != nil {
		return nil, err
	}
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(frame)
	_, _ = xof.Write([]byte{mode})
	writeSamplingParameters(xof, binding)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(prefix)))
	_, _ = xof.Write(count[:])
	var word [8]byte
	for _, value := range prefix {
		binary.BigEndian.PutUint64(word[:], value)
		_, _ = xof.Write(word[:])
	}
	binary.BigEndian.PutUint32(count[:], uint32(len(seed)))
	_, _ = xof.Write(count[:])
	_, _ = xof.Write(seed)
	return xof, nil
}

func writeSamplingParameters(xof *sha3.SHAKE, binding Binding) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], binding.Q)
	_, _ = xof.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(binding.NLeaves))
	_, _ = xof.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(binding.OmegaSize))
	_, _ = xof.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(binding.Ell))
	_, _ = xof.Write(buf[:])
}

func sampleDistinctSuffix(stream *bufferedShakeReader, q uint64, count int, prefix []uint64) ([]uint64, error) {
	points := make([]uint64, 0, count)
	set := newDistinctSet(q, count)
	for _, value := range prefix {
		if !set.add(value) {
			return nil, fmt.Errorf("duplicate prefix point %d", value)
		}
		points = append(points, value)
	}
	for len(points) < count {
		value, err := sampleUniformMod(stream, q)
		if err != nil {
			return nil, err
		}
		if !set.add(value) {
			continue
		}
		points = append(points, value)
	}
	return points, nil
}

type distinctSet interface{ add(uint64) bool }

type bitDistinctSet []byte

func (s bitDistinctSet) add(value uint64) bool {
	byteIndex := value >> 3
	mask := byte(1 << (value & 7))
	if s[byteIndex]&mask != 0 {
		return false
	}
	s[byteIndex] |= mask
	return true
}

type mapDistinctSet map[uint64]struct{}

func (s mapDistinctSet) add(value uint64) bool {
	if _, exists := s[value]; exists {
		return false
	}
	s[value] = struct{}{}
	return true
}

func newDistinctSet(q uint64, expected int) distinctSet {
	if q <= uint64(maxDistinctBitsetBytes)*8 {
		return make(bitDistinctSet, int((q+7)/8))
	}
	return make(mapDistinctSet, expected)
}

func sampleUniformMod(stream *bufferedShakeReader, q uint64) (uint64, error) {
	if q == 0 {
		return 0, errors.New("q must be > 0")
	}
	max := ^uint64(0)
	limit := max - (max % q)
	for {
		x, err := stream.nextU64()
		if err != nil {
			return 0, err
		}
		if x < limit {
			return x % q, nil
		}
	}
}
