package piop

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

// xof models the extendable-output function used by the Fiat-Shamir layer.
type xof interface {
	Expand(parts ...[]byte) []byte
}

// shake256XOF is a SHAKE-256 XOF with an exact output length.
type shake256XOF struct{ outLen int }

// newShake256XOF returns a SHAKE-256 XOF that emits outLen bytes per squeeze.
func newShake256XOF(outLen int) (shake256XOF, error) {
	if outLen < 16 || outLen > 64 {
		return shake256XOF{}, fmt.Errorf("SHAKE-256 output length=%d bytes outside 16..64", outLen)
	}
	return shake256XOF{outLen: outLen}, nil
}

func (s shake256XOF) Expand(parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	out := make([]byte, s.outLen)
	_, _ = h.Read(out)
	return out
}

type fsCounterExpander interface {
	expand(counter uint64) ([]byte, error)
}

type shake256CounterExpander struct {
	prefixState []byte
	shake       *sha3.SHAKE
	out         []byte
}

func (s shake256XOF) newCounterExpander(prefix []byte) (fsCounterExpander, error) {
	if s.outLen <= 0 {
		return nil, errors.New("SHAKE-256 output length must be positive")
	}
	h := sha3.NewSHAKE256()
	_, _ = h.Write(prefix)
	state, err := h.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("snapshot SHAKE-256 round prefix: %w", err)
	}
	return &shake256CounterExpander{prefixState: state, shake: sha3.NewSHAKE256(), out: make([]byte, s.outLen)}, nil
}

func newBuiltinCounterExpander(xof xof, prefix []byte) (fsCounterExpander, bool, error) {
	switch builtin := xof.(type) {
	case shake256XOF:
		expander, err := builtin.newCounterExpander(prefix)
		return expander, true, err
	case *shake256XOF:
		if builtin != nil {
			expander, err := builtin.newCounterExpander(prefix)
			return expander, true, err
		}
	}
	return nil, false, nil
}

func (s *shake256CounterExpander) expand(counter uint64) ([]byte, error) {
	if s == nil || s.shake == nil || len(s.out) == 0 || len(s.prefixState) == 0 {
		return nil, errors.New("invalid SHAKE-256 counter expander")
	}
	if err := s.shake.UnmarshalBinary(s.prefixState); err != nil {
		return nil, fmt.Errorf("restore SHAKE-256 round prefix: %w", err)
	}
	var suffix [8]byte
	binary.BigEndian.PutUint64(suffix[:], counter)
	_, _ = s.shake.Write(suffix[:])
	if _, err := s.shake.Read(s.out); err != nil {
		return nil, fmt.Errorf("squeeze SHAKE-256 round: %w", err)
	}
	return s.out, nil
}

func builtinShakeOutputBytes(x xof) (int, bool) {
	switch builtin := x.(type) {
	case shake256XOF:
		return builtin.outLen, true
	case *shake256XOF:
		if builtin != nil {
			return builtin.outLen, true
		}
	}
	return 0, false
}

func fsSaltBytesForOpts(opts proofConfig) int {
	if opts.SaltBits <= 0 || opts.SaltBits%8 != 0 {
		return 0
	}
	return opts.SaltBits / 8
}

func fsCollisionSpaceBits(lambda, saltLen int) int {
	if lambda <= 0 {
		lambda = retainedFSLambda
	}
	bits := 2 * lambda
	if saltLen > 0 && 8*saltLen < bits {
		bits = 8 * saltLen
	}
	return bits
}

// fsParams contains the exact retained Fiat-Shamir policy. Identity must be a
// fully manifest-bound protocolid.Binding; no alternate identity fallback exists.
type fsParams struct {
	Lambda     int
	Kappa      [4]int
	OutputBits int
	Identity   protocolid.Binding
}

type fsTranscript struct {
	xof         xof
	params      fsParams
	initial     []byte
	ctr         [4]uint64
	h           [4][]byte
	phase       *PhaseRecorder
	phasePrefix string
}

// newFSChecked is the sole Fiat-Shamir constructor.
func newFSChecked(x xof, salt []byte, params fsParams) (*fsTranscript, error) {
	if x == nil {
		return nil, errors.New("newFSChecked: nil XOF")
	}
	profile, err := validateProtocolBinding(params.Identity)
	if err != nil {
		return nil, fmt.Errorf("newFSChecked: %w", err)
	}
	if params.Identity.HasRound {
		return nil, errors.New("newFSChecked: initialization identity must not carry a round")
	}
	phase := profile.Issuance
	if params.Identity.Phase == protocolid.PhaseShowing {
		phase = profile.Showing
	}
	if params.Lambda <= 0 {
		return nil, fmt.Errorf("newFSChecked: security parameter lambda=%d must be positive", params.Lambda)
	}
	if params.OutputBits <= 0 || params.OutputBits%8 != 0 || !decsHashWidthSupportedForFS(params.OutputBits) {
		return nil, fmt.Errorf("newFSChecked: unsupported output width %d bits", params.OutputBits)
	}
	if params.OutputBits != phase.FSOutputBits {
		return nil, fmt.Errorf("newFSChecked: output width=%d bits want profile width=%d", params.OutputBits, phase.FSOutputBits)
	}
	for round, kappa := range params.Kappa {
		if kappa < 0 || kappa > params.OutputBits {
			return nil, fmt.Errorf("newFSChecked: round %d grinding bits=%d outside 0..%d", round, kappa, params.OutputBits)
		}
	}
	if params.Kappa != phase.Kappa {
		return nil, fmt.Errorf("newFSChecked: grinding vector=%v want profile vector=%v", params.Kappa, phase.Kappa)
	}
	if len(salt)*8 != phase.SaltBits {
		return nil, fmt.Errorf("newFSChecked: salt width=%d bits want profile width=%d", len(salt)*8, phase.SaltBits)
	}
	outLen, ok := builtinShakeOutputBytes(x)
	if !ok {
		return nil, fmt.Errorf("newFSChecked: unsupported XOF implementation %T", x)
	}
	if outLen*8 != params.OutputBits {
		return nil, fmt.Errorf("newFSChecked: XOF output=%d bits want=%d", outLen*8, params.OutputBits)
	}
	domain, err := protocolid.Frame(protocolid.ComponentFiatShamir, protocolid.PurposeInitialize, params.Identity)
	if err != nil {
		return nil, fmt.Errorf("newFSChecked: initialize domain: %w", err)
	}
	initial := appendFSLengthPrefixed(nil, domain)
	initial = appendFSLengthPrefixed(initial, salt)
	initial = binary.BigEndian.AppendUint32(initial, uint32(params.OutputBits))
	return &fsTranscript{
		xof: x, params: params, initial: initial,
	}, nil
}

func decsHashWidthSupportedForFS(bits int) bool {
	return bits > 0 && bits%8 == 0 && bits/8 >= 16 && bits/8 <= 64
}

// resolveFSOutputBits rejects fallback or accounting-only widths.
func resolveFSOutputBits(opts proofConfig) (int, error) {
	if opts.FSOutputBits <= 0 || opts.FSOutputBits%8 != 0 || !decsHashWidthSupportedForFS(opts.FSOutputBits) {
		return 0, fmt.Errorf("Fiat-Shamir output bits=%d are unsupported", opts.FSOutputBits)
	}
	if opts.FSCollisionBits != opts.FSOutputBits || opts.DECSHashBits != opts.FSOutputBits {
		return 0, fmt.Errorf("FSOutputBits == FSCollisionBits == DECSHashBits is required, got (%d,%d,%d)", opts.FSOutputBits, opts.FSCollisionBits, opts.DECSHashBits)
	}
	return opts.FSOutputBits, nil
}

func fsOutputBytesForOpts(opts proofConfig) (int, error) {
	bits, err := resolveFSOutputBits(opts)
	if err != nil {
		return 0, err
	}
	return bits / 8, nil
}

func newFSForOpts(opts proofConfig, salt []byte, layout rowLayout) (*fsTranscript, error) {
	outBytes, err := fsOutputBytesForOpts(opts)
	if err != nil {
		return nil, err
	}
	binding, err := opts.protocolBinding()
	if err != nil {
		return nil, err
	}
	if (layout.IntGenISISPreSign != nil && binding.Phase != protocolid.PhaseIssuance) ||
		(layout.IntGenISISShowing != nil && binding.Phase != protocolid.PhaseShowing) {
		return nil, errors.New("Fiat-Shamir phase does not match relation layout")
	}
	xof, err := newShake256XOF(outBytes)
	if err != nil {
		return nil, err
	}
	return newFSChecked(xof, salt, fsParams{
		Lambda: opts.Lambda, Kappa: opts.Kappa, OutputBits: outBytes * 8, Identity: binding,
	})
}

func newFSForProof(proof *Proof) (*fsTranscript, error) {
	if proof == nil {
		return nil, errors.New("nil proof")
	}
	opts := proofConfig{
		ProfileID:      proof.ProfileID,
		ManifestDigest: proof.ManifestDigest, Phase: proof.Phase,
		RelationID: proof.RelationID, LayoutID: proof.LayoutID,
		Lambda: proof.Lambda, Kappa: proof.Kappa,
		FSOutputBits: proof.FSOutputBits, FSCollisionBits: proof.FSOutputBits,
		DECSHashBits: proof.FSOutputBits,
	}
	return newFSForOpts(opts, proof.Salt, proof.rowLayout)
}

func (fs *fsTranscript) setPhaseRecorder(recorder *PhaseRecorder, prefix string) {
	if fs != nil {
		fs.phase, fs.phasePrefix = recorder, prefix
	}
}

func phasePrefixForRowLayout(layout rowLayout) string {
	switch {
	case layout.IntGenISISPreSign != nil:
		return "issuance"
	case layout.IntGenISISShowing != nil:
		return "showing"
	default:
		return "proof"
	}
}

func (fs *fsTranscript) grindAndDerive(round int, material [][]byte) (digest []byte, counter uint64, err error) {
	if fs == nil || round < 0 || round >= len(fs.ctr) {
		return nil, 0, errors.New("invalid Fiat-Shamir state or round")
	}
	kappa, counter := fs.params.Kappa[round], fs.ctr[round]
	var prefixStart time.Time
	if fs.phase != nil {
		prefixStart = time.Now()
	}
	prefix, err := fs.roundInputPrefix(round, material)
	if err != nil {
		return nil, 0, err
	}
	expander, _, err := newBuiltinCounterExpander(fs.xof, prefix)
	if err != nil {
		return nil, 0, fmt.Errorf("prepare Fiat-Shamir round %d: %w", round, err)
	}
	if fs.phase != nil {
		fs.phase.RecordDuration(fs.phaseLabel(round, "prefix"), time.Since(prefixStart))
	}
	var loopStart time.Time
	if fs.phase != nil {
		loopStart = time.Now()
	}
	for {
		var candidate []byte
		if expander != nil {
			candidate, err = expander.expand(counter)
		} else {
			var input []byte
			input, err = fs.roundInputAt(round, material, counter)
			if err == nil {
				candidate = fs.xof.Expand(input)
			}
		}
		if err != nil {
			return nil, 0, fmt.Errorf("derive Fiat-Shamir round %d: %w", round, err)
		}
		if len(candidate)*8 != fs.params.OutputBits {
			return nil, 0, fmt.Errorf("Fiat-Shamir round %d XOF emitted %d bits, want %d", round, len(candidate)*8, fs.params.OutputBits)
		}
		if hasZeroPrefix(candidate, kappa) {
			if fs.phase != nil {
				fs.phase.RecordDuration(fs.phaseLabel(round, "counter_loop"), time.Since(loopStart))
			}
			fs.h[round], fs.ctr[round] = append([]byte(nil), candidate...), counter
			return append([]byte(nil), fs.h[round]...), counter, nil
		}
		counter++
		if counter == 0 {
			return nil, 0, fmt.Errorf("Fiat-Shamir round %d grinding counter exhausted", round)
		}
	}
}

func (fs *fsTranscript) phaseLabel(round int, suffix string) string {
	if fs.phasePrefix == "" {
		return fmt.Sprintf("fs.round%d.%s", round+1, suffix)
	}
	return fmt.Sprintf("%s.fs.round%d.%s", fs.phasePrefix, round+1, suffix)
}

func (fs *fsTranscript) roundInputPrefix(round int, material [][]byte) ([]byte, error) {
	if fs == nil || round < 0 || round >= len(fs.h) {
		return nil, errors.New("invalid Fiat-Shamir state or round")
	}
	binding := fs.params.Identity
	binding.Round, binding.HasRound = uint8(round), true
	domain, err := protocolid.Frame(protocolid.ComponentFiatShamir, protocolid.PurposeRound, binding)
	if err != nil {
		return nil, fmt.Errorf("Fiat-Shamir round domain: %w", err)
	}
	input := appendFSLengthPrefixed(nil, domain)
	if round == 0 {
		input = appendFSLengthPrefixed(input, fs.initial)
	} else {
		if len(fs.h[round-1]) == 0 {
			return nil, fmt.Errorf("Fiat-Shamir round %d is missing the previous digest", round)
		}
		input = appendFSLengthPrefixed(input, fs.h[round-1])
	}
	input = binary.BigEndian.AppendUint32(input, uint32(len(material)))
	for _, part := range material {
		input = appendFSLengthPrefixed(input, part)
	}
	return input, nil
}

func (fs *fsTranscript) roundInputAt(round int, material [][]byte, counter uint64) ([]byte, error) {
	prefix, err := fs.roundInputPrefix(round, material)
	if err != nil {
		return nil, err
	}
	return binary.BigEndian.AppendUint64(prefix, counter), nil
}

// expandRoundAt evaluates one authoritative counter and never searches.
func (fs *fsTranscript) expandRoundAt(round int, material [][]byte, counter uint64) ([]byte, error) {
	if fs == nil || round < 0 || round >= len(fs.h) {
		return nil, errors.New("invalid Fiat-Shamir state or round")
	}
	prefix, err := fs.roundInputPrefix(round, material)
	if err != nil {
		return nil, err
	}
	if fast, ok, err := newBuiltinCounterExpander(fs.xof, prefix); err != nil {
		return nil, err
	} else if ok {
		return fast.expand(counter)
	}
	digest := fs.xof.Expand(binary.BigEndian.AppendUint64(prefix, counter))
	if len(digest)*8 != fs.params.OutputBits {
		return nil, fmt.Errorf("Fiat-Shamir round %d XOF emitted %d bits, want %d", round, len(digest)*8, fs.params.OutputBits)
	}
	return digest, nil
}

func appendFSLengthPrefixed(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(value)))
	return append(dst, value...)
}

func hasZeroPrefix(buf []byte, kappa int) bool {
	if kappa <= 0 {
		return true
	}
	needed := (kappa + 7) / 8
	if len(buf) < needed {
		return false
	}
	for i := 0; i < kappa/8; i++ {
		if buf[i] != 0 {
			return false
		}
	}
	if kappa%8 == 0 {
		return true
	}
	return buf[kappa/8]&byte(0xff<<(8-kappa%8)) == 0
}
