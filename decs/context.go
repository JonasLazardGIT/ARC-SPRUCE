package decs

import (
	"encoding/binary"
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

const (
	MinSaltBytes = 16
	MaxSaltBytes = 64
)

// CommitmentRole is the typed label bound into every DECS commitment. The
// retained protocol has one role: its main committed rows.
type CommitmentRole string

const (
	CommitmentRoleMain CommitmentRole = "main"
)

// CommitmentContext is public auxiliary input to every DECS hash. Identity
// binds the complete profile, phase, relation, and layout. Salt is the
// proof-global salt; callers pass the same context to commitment and
// verification. The context is copied when retained by a prover or verifier.
type CommitmentContext struct {
	Identity protocolid.Binding
	Role     CommitmentRole
	Salt     []byte
}

// Validate checks the context-level canonicality enforced by DECS. A higher
// layer remains responsible for checking the exact salt width declared by its
// manifest; DECS accepts the maintained 16..64-byte range.
func (c CommitmentContext) Validate() error {
	if err := c.Identity.Validate(); err != nil {
		return fmt.Errorf("decs: commitment identity: %w", err)
	}
	if err := validateCommitmentRole(c.Role); err != nil {
		return err
	}
	if len(c.Salt) < MinSaltBytes || len(c.Salt) > MaxSaltBytes {
		return fmt.Errorf("decs: salt width=%d outside %d..%d", len(c.Salt), MinSaltBytes, MaxSaltBytes)
	}
	return nil
}

func validateCommitmentRole(role CommitmentRole) error {
	switch role {
	case CommitmentRoleMain:
		return nil
	default:
		return fmt.Errorf("decs: unsupported commitment role %q", role)
	}
}

func cloneCommitmentContext(c CommitmentContext) CommitmentContext {
	c.Salt = append([]byte(nil), c.Salt...)
	return c
}

// The append helpers let hot commitment paths reuse one backing buffer per
// worker. Passing small stack arrays through the sha3.ShakeHash interface makes
// every integer write escape to the heap; a single buffered write avoids those
// allocations without changing the transcript bytes.
func appendUint32(dst []byte, v uint32) []byte {
	return binary.BigEndian.AppendUint32(dst, v)
}

func appendUint64(dst []byte, v uint64) []byte {
	return binary.BigEndian.AppendUint64(dst, v)
}

func appendLengthPrefixed(dst, value []byte) []byte {
	dst = appendUint32(dst, uint32(len(value)))
	return append(dst, value...)
}

func commitmentFramePrefix(component protocolid.Component, purpose protocolid.Purpose, ctx CommitmentContext) ([]byte, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	framed, err := protocolid.Frame(component, purpose, ctx.Identity)
	if err != nil {
		return nil, err
	}
	framed = appendLengthPrefixed(framed, []byte(ctx.Role))
	return appendLengthPrefixed(framed, ctx.Salt), nil
}

// hashLeaf returns the canonical leaf hash. All indices, evaluation
// points, moduli, and residues use full-width uint64 encodings. Counts and
// byte strings are explicitly framed.
func hashLeaf(
	ctx CommitmentContext,
	index, point, modulus uint64,
	pvals, mvals []uint64,
	tape []byte,
	hashBytes int,
) ([]byte, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if modulus < 2 {
		return nil, fmt.Errorf("decs: invalid leaf modulus %d", modulus)
	}
	if !IsSupportedHashBytes(hashBytes) {
		return nil, fmt.Errorf("decs: invalid leaf hash width %d", hashBytes)
	}
	if !IsSupportedTapeBytes(len(tape)) {
		return nil, fmt.Errorf("decs: invalid tape width %d", len(tape))
	}
	for i, value := range pvals {
		if value >= modulus {
			return nil, fmt.Errorf("decs: non-canonical P value at column %d", i)
		}
	}
	for i, value := range mvals {
		if value >= modulus {
			return nil, fmt.Errorf("decs: non-canonical M value at column %d", i)
		}
	}
	return hashLeafWith(sha3.NewShake256(), ctx, index, point, modulus, pvals, mvals, tape, hashBytes)
}

func hashLeafWith(
	h sha3.ShakeHash,
	ctx CommitmentContext,
	index, point, modulus uint64,
	pvals, mvals []uint64,
	tape []byte,
	hashBytes int,
) ([]byte, error) {
	prefix, err := leafFramePrefix(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]byte, hashBytes)
	hashLeafWithPrefixInto(h, nil, out, prefix, index, point, modulus, pvals, mvals, tape)
	return out, nil
}

// hashLeafWithPrefixInto is the commitment hot path. prefix is the immutable
// output of leafFramePrefix for ctx; reusing it avoids re-encoding the domain,
// version, role, and salt for every leaf while preserving identical bytes.
func hashLeafWithPrefixInto(
	h sha3.ShakeHash,
	scratch, out, prefix []byte,
	index, point, modulus uint64,
	pvals, mvals []uint64,
	tape []byte,
) []byte {
	scratch = frameLeafWithPrefixInto(scratch, prefix, index, point, modulus, pvals, mvals, tape)
	shakeFrameInto(h, out, scratch)
	return scratch
}

func leafFramePrefix(ctx CommitmentContext) ([]byte, error) {
	return commitmentFramePrefix(protocolid.ComponentDECS, protocolid.PurposeLeaf, ctx)
}

func frameLeafWithPrefixInto(
	scratch, prefix []byte,
	index, point, modulus uint64,
	pvals, mvals []uint64,
	tape []byte,
) []byte {
	scratch = append(scratch[:0], prefix...)
	return appendLeafFrameSuffix(scratch, index, point, modulus, pvals, mvals, tape)
}

func appendLeafFrameSuffix(
	scratch []byte,
	index, point, modulus uint64,
	pvals, mvals []uint64,
	tape []byte,
) []byte {
	scratch = appendUint64(scratch, index)
	scratch = appendUint64(scratch, point)
	scratch = appendUint64(scratch, modulus)
	scratch = appendUint32(scratch, uint32(len(pvals)))
	for _, value := range pvals {
		scratch = appendUint64(scratch, value)
	}
	scratch = appendUint32(scratch, uint32(len(mvals)))
	for _, value := range mvals {
		scratch = appendUint64(scratch, value)
	}
	scratch = appendLengthPrefixed(scratch, tape)
	return scratch
}

func shakeFrameInto(h sha3.ShakeHash, out, frame []byte) {
	h.Reset()
	_, _ = h.Write(frame)
	_, _ = h.Read(out)
}

func validateOpening(ctx CommitmentContext, open *DECSOpening, tapeBytes int) error {
	if err := ctx.Validate(); err != nil {
		return err
	}
	if open == nil {
		return fmt.Errorf("decs: nil opening")
	}
	if open.Role != ctx.Role {
		return fmt.Errorf("decs: opening role=%q want=%q", open.Role, ctx.Role)
	}
	if open.TapeBytes != tapeBytes || !IsSupportedTapeBytes(open.TapeBytes) {
		return fmt.Errorf("decs: opening tape width=%d want=%d", open.TapeBytes, tapeBytes)
	}
	if err := validateOpeningIndexEncoding(open); err != nil {
		return err
	}
	if open.PEncoding > ResidueEncodingOmitColumns || open.MEncoding > ResidueEncodingOmitColumns {
		return fmt.Errorf("decs: unsupported residue encoding")
	}
	n := open.EntryCount()
	if len(open.Tapes) != n {
		return fmt.Errorf("decs: opening tape count=%d want=%d", len(open.Tapes), n)
	}
	for i, tape := range open.Tapes {
		if len(tape) != tapeBytes {
			return fmt.Errorf("decs: opening tape[%d] width=%d want=%d", i, len(tape), tapeBytes)
		}
	}
	return nil
}

func validateOpeningIndexEncoding(open *DECSOpening) error {
	maxInt := int(^uint(0) >> 1)
	if open.MaskCount < 0 || (open.MaskCount > 0 && open.MaskBase < 0) || open.TailCount < 0 {
		return fmt.Errorf("decs: negative opening index metadata")
	}
	if open.MaskCount > 0 && open.MaskBase > maxInt-(open.MaskCount-1) {
		return fmt.Errorf("decs: mask index range overflows int")
	}
	if len(open.Indices) > 0 {
		if len(open.IndexBits) != 0 || open.IndexBitWidth != 0 {
			return fmt.Errorf("decs: opening mixes explicit and packed indices")
		}
		if open.TailCount != 0 && open.TailCount != len(open.Indices) {
			return fmt.Errorf("decs: explicit tail count mismatch")
		}
		if open.MaskCount > maxInt-len(open.Indices) {
			return fmt.Errorf("decs: opening entry count overflows int")
		}
		return validateStrictlyIncreasingOpeningIndices(open)
	}
	if open.TailCount == 0 {
		if len(open.IndexBits) != 0 || open.IndexBitWidth != 0 {
			return fmt.Errorf("decs: opening has index bits without tail indices")
		}
		return validateStrictlyIncreasingOpeningIndices(open)
	}
	if len(open.IndexBits) == 0 {
		return fmt.Errorf("decs: packed tail indices are missing")
	}
	width := open.tailIndexBitWidth()
	if width <= 0 || width > 63 {
		return fmt.Errorf("decs: invalid packed index width %d", width)
	}
	if open.TailCount > int(^uint(0)>>1)/width {
		return fmt.Errorf("decs: packed index size overflows")
	}
	totalBits := open.TailCount * width
	wantBytes := (totalBits + 7) / 8
	if len(open.IndexBits) != wantBytes {
		return fmt.Errorf("decs: packed index bytes=%d want=%d", len(open.IndexBits), wantBytes)
	}
	if unused := wantBytes*8 - totalBits; unused > 0 {
		usedBits := 8 - unused
		if open.IndexBits[wantBytes-1]>>usedBits != 0 {
			return fmt.Errorf("decs: non-canonical packed index padding")
		}
	}
	if open.MaskCount > maxInt-open.TailCount {
		return fmt.Errorf("decs: opening entry count overflows int")
	}
	return validateStrictlyIncreasingOpeningIndices(open)
}

func validateStrictlyIncreasingOpeningIndices(open *DECSOpening) error {
	previous := -1
	for i := 0; i < open.EntryCount(); i++ {
		idx := open.IndexAt(i)
		if idx < 0 {
			return fmt.Errorf("decs: malformed opening index at position %d", i)
		}
		if idx <= previous {
			return fmt.Errorf("decs: opening indices are not strictly increasing at %d", idx)
		}
		previous = idx
	}
	return nil
}
