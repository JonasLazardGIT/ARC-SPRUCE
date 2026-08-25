package piop

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"arc-spruce.invalid/artifact/internal/boundedcache"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

// canonicalProofCodecProfile is part of the Fiat--Shamir public statement.
// The Merkle frontier is the exact positional frontier derived from the
// Fiat--Shamir tail. No node count, positions, or zero padding are carried on
// the wire.
const canonicalProofCodecProfile = "canonical-radix-q-positional-frontier"

const (
	canonicalProofFieldEncoding       = "radix-q;group=1024"
	canonicalProofQKernelEncoding     = "kernel-sum-omega-constant"
	canonicalProofRadixQGroupElements = 1024
)

const (
	// Groups are deliberately bounded.  A group contains at most about 2.5 KiB
	// of field data for the maintained 20-bit modulus, keeping adversarial
	// decoder arithmetic and allocations independent of the proof dimensions.
	canonicalRadixQGroupElements = canonicalProofRadixQGroupElements
)

func canonicalProofCodecProfileBytes() ([]byte, error) {
	out, err := protocolid.SemanticFrame(protocolid.SemanticProofCodec)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof codec frame: %w", err)
	}
	out = appendLengthPrefixed(out, []byte(canonicalProofCodecProfile))
	out = appendLengthPrefixed(out, []byte(canonicalProofFieldEncoding))
	out = appendLengthPrefixed(out, []byte(canonicalProofQKernelEncoding))
	out = binary.BigEndian.AppendUint64(out, canonicalProofRadixQGroupElements)
	return out, nil
}

// canonicalRadixQMatrixByteLen returns the exact, dimension-derived length
// of a row-major radix-q matrix.  Each bounded group encodes
//
//	a_0 + a_1 q + ... + a_{r-1} q^{r-1} < q^r
//
// in a fixed-width, big-endian byte string.  No dimensions or group lengths
// are accepted from the wire.
func canonicalRadixQMatrixByteLen(rows, cols int, q uint64) (int, error) {
	count, err := checkedCanonicalElementCount(rows, cols)
	if err != nil {
		return 0, err
	}
	return canonicalRadixQElementsByteLen(count, q)
}

func canonicalRadixQElementsByteLen(count int, q uint64) (int, error) {
	if count <= 0 || count > canonicalProofMaxElements || q <= 1 {
		return 0, errors.New("PIOP: canonical radix-q: invalid element count or modulus")
	}
	total := 0
	for remaining := count; remaining > 0; {
		group := remaining
		if group > canonicalRadixQGroupElements {
			group = canonicalRadixQGroupElements
		}
		params, err := canonicalRadixQGroupParamsCached(group, q)
		if err != nil {
			return 0, err
		}
		width := params.width
		if width <= 0 || total > canonicalProofMaxBytes-width {
			return 0, errors.New("PIOP: canonical radix-q: encoded length overflow")
		}
		total += width
		remaining -= group
	}
	return total, nil
}

type canonicalRadixQGroupKey struct {
	count int
	q     uint64
}

type canonicalRadixQGroupPlan struct {
	width   int
	limit   *big.Int
	maxBits int
}

// The canonical codec uses a small fixed collection of public (q,count)
// pairs. Computing q^count dominates setup for every bounded group, so retain
// immutable plans and share them across prepared encoders and decoders.
const canonicalRadixQGroupPlanCapacity = 32

var canonicalRadixQGroupPlans = boundedcache.New[canonicalRadixQGroupKey, *canonicalRadixQGroupPlan](canonicalRadixQGroupPlanCapacity)

func canonicalRadixQGroupParamsCached(count int, q uint64) (*canonicalRadixQGroupPlan, error) {
	if count <= 0 || count > canonicalRadixQGroupElements || q <= 1 {
		return nil, errors.New("PIOP: canonical radix-q: invalid group")
	}
	key := canonicalRadixQGroupKey{count: count, q: q}
	return canonicalRadixQGroupPlans.GetOrCreate(key, func() (*canonicalRadixQGroupPlan, error) {
		limit := new(big.Int).Exp(new(big.Int).SetUint64(q), big.NewInt(int64(count)), nil)
		max := new(big.Int).Sub(new(big.Int).Set(limit), big.NewInt(1))
		plan := &canonicalRadixQGroupPlan{
			width:   (max.BitLen() + 7) / 8,
			limit:   limit,
			maxBits: max.BitLen(),
		}
		if plan.width <= 0 || plan.width > canonicalProofMaxBytes {
			return nil, errors.New("PIOP: canonical radix-q: invalid group width")
		}
		return plan, nil
	})
}

func packCanonicalFqMatrixRadixQ(matrix [][]uint64, q uint64) ([]byte, error) {
	if len(matrix) == 0 || len(matrix[0]) == 0 {
		return nil, errors.New("PIOP: canonical radix-q: cannot pack empty field matrix")
	}
	rows, cols := len(matrix), len(matrix[0])
	for i, row := range matrix {
		if len(row) != cols {
			return nil, fmt.Errorf("PIOP: canonical radix-q: ragged field matrix row %d", i)
		}
	}
	return packCanonicalFqValuesRadixQ(rows, cols, q, func(index int) uint64 {
		return matrix[index/cols][index%cols]
	})
}

func packCanonicalFqValuesRadixQ(rows, cols int, q uint64, valueAt func(index int) uint64) ([]byte, error) {
	if valueAt == nil {
		return nil, errors.New("PIOP: canonical radix-q: nil field-value source")
	}
	count, err := checkedCanonicalElementCount(rows, cols)
	if err != nil {
		return nil, err
	}
	width, err := canonicalRadixQElementsByteLen(count, q)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, width)
	// Three 20-bit radix-q digits fit in uint64 for every maintained field.
	// Folding q^3 chunks cuts the number of growing big.Int multiplications by
	// almost three while producing the identical integer and wire bytes. Fall
	// back to one digit for any future modulus whose cube does not fit.
	digitsPerStep := 1
	stepBase := q
	if q2Hi, q2 := bits.Mul64(q, q); q2Hi == 0 {
		if q3Hi, q3 := bits.Mul64(q2, q); q3Hi == 0 {
			digitsPerStep = 3
			stepBase = q3
		}
	}
	stepBaseBig := new(big.Int).SetUint64(stepBase)
	chunkValue := func(start, digits int) (uint64, error) {
		value := valueAt(start)
		if value >= q {
			return 0, fmt.Errorf("PIOP: canonical radix-q: noncanonical field value at (%d,%d)", start/cols, start%cols)
		}
		power := q
		for i := 1; i < digits; i++ {
			digit := valueAt(start + i)
			if digit >= q {
				return 0, fmt.Errorf("PIOP: canonical radix-q: noncanonical field value at (%d,%d)", (start+i)/cols, (start+i)%cols)
			}
			value += digit * power
			power *= q
		}
		return value, nil
	}
	code := new(big.Int)
	var digit big.Int
	for offset := 0; offset < count; {
		group := count - offset
		if group > canonicalRadixQGroupElements {
			group = canonicalRadixQGroupElements
		}
		plan, err := canonicalRadixQGroupParamsCached(group, q)
		if err != nil {
			return nil, err
		}
		firstDigits := group % digitsPerStep
		if firstDigits == 0 {
			firstDigits = digitsPerStep
		}
		chunkStart := offset + group - firstDigits
		chunk, err := chunkValue(chunkStart, firstDigits)
		if err != nil {
			return nil, err
		}
		code.SetUint64(chunk)
		for chunkStart -= digitsPerStep; chunkStart >= offset; chunkStart -= digitsPerStep {
			code.Mul(code, stepBaseBig)
			chunk, err = chunkValue(chunkStart, digitsPerStep)
			if err != nil {
				return nil, err
			}
			digit.SetUint64(chunk)
			code.Add(code, &digit)
		}
		start := len(out)
		out = append(out, make([]byte, plan.width)...)
		code.FillBytes(out[start:])
		offset += group
	}
	if len(out) != width {
		return nil, errors.New("PIOP: canonical radix-q: internal encoded-length mismatch")
	}
	return out, nil
}

func unpackCanonicalFqMatrixRadixQ(data []byte, rows, cols int, q uint64) ([][]uint64, error) {
	count, err := checkedCanonicalElementCount(rows, cols)
	if err != nil {
		return nil, err
	}
	want, err := canonicalRadixQElementsByteLen(count, q)
	if err != nil {
		return nil, err
	}
	if len(data) != want {
		return nil, fmt.Errorf("radix-q field payload bytes=%d want=%d", len(data), want)
	}
	flat := make([]uint64, count)
	digitsPerStep := 1
	stepBase := q
	if q2Hi, q2 := bits.Mul64(q, q); q2Hi == 0 {
		if q3Hi, q3 := bits.Mul64(q2, q); q3Hi == 0 {
			digitsPerStep = 3
			stepBase = q3
		}
	}
	stepBaseBig := new(big.Int).SetUint64(stepBase)
	var code, quotient, remainder big.Int
	byteOffset := 0
	for elemOffset := 0; elemOffset < count; {
		group := count - elemOffset
		if group > canonicalRadixQGroupElements {
			group = canonicalRadixQGroupElements
		}
		plan, err := canonicalRadixQGroupParamsCached(group, q)
		if err != nil {
			return nil, err
		}
		payload := data[byteOffset : byteOffset+plan.width]
		spare := plan.width*8 - plan.maxBits
		if spare > 0 && payload[0]>>(8-spare) != 0 {
			return nil, errors.New("nonzero spare radix-q field bits")
		}
		code.SetBytes(payload)
		if code.Cmp(plan.limit) >= 0 {
			return nil, errors.New("radix-q field group is outside the canonical range")
		}
		for i := 0; i < group; i += digitsPerStep {
			quotient.QuoRem(&code, stepBaseBig, &remainder)
			chunk := remainder.Uint64()
			chunkDigits := digitsPerStep
			if remaining := group - i; chunkDigits > remaining {
				chunkDigits = remaining
			}
			for j := 0; j < chunkDigits; j++ {
				flat[elemOffset+i+j] = chunk % q
				chunk /= q
			}
			if chunk != 0 {
				return nil, errors.New("radix-q field chunk has a nonzero quotient")
			}
			code.Set(&quotient)
		}
		if code.Sign() != 0 {
			return nil, errors.New("radix-q field group has a nonzero quotient")
		}
		elemOffset += group
		byteOffset += plan.width
	}
	if byteOffset != len(data) {
		return nil, errors.New("radix-q field payload has trailing bytes")
	}
	out := make([][]uint64, rows)
	for i := range out {
		start, end := i*cols, (i+1)*cols
		// Cap each row at its logical width so an internal append cannot
		// overwrite the following row in the shared contiguous arena.
		out[i] = flat[start:end:end]
	}
	return out, nil
}

func takeCanonicalFqMatrixRadixQ(reader *canonicalProofReader, rows, cols int, q uint64, name string) ([][]uint64, error) {
	if reader == nil {
		return nil, errors.New("PIOP: canonical radix-q: nil reader")
	}
	width, err := canonicalRadixQMatrixByteLen(rows, cols, q)
	if err != nil {
		return nil, err
	}
	payload, err := reader.take(width)
	if err != nil {
		return nil, err
	}
	matrix, err := unpackCanonicalFqMatrixRadixQ(payload, rows, cols, q)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %s: %w", name, err)
	}
	return matrix, nil
}

// canonicalQKernelTranscriptBytes injectively frames the compact Q
// coordinates used by Fiat--Shamir round 3.  Geometry is included even though
// it is verifier-derived, making cross-profile reuse impossible.
func canonicalQKernelTranscriptBytes(compact [][]uint64, omega []uint64, q uint64) ([]byte, error) {
	if len(compact) == 0 || len(compact[0]) == 0 || len(omega) == 0 {
		return nil, errors.New("PIOP: canonical Q kernel: empty transcript input")
	}
	payload, err := packCanonicalFqMatrixRadixQ(compact, q)
	if err != nil {
		return nil, err
	}
	return canonicalQKernelTranscriptPayloadBytes(len(compact), len(compact[0]), omega, q, payload)
}

func canonicalQKernelTranscriptPayloadBytes(rows, cols int, omega []uint64, q uint64, payload []byte) ([]byte, error) {
	if rows <= 0 || cols <= 0 || len(omega) == 0 {
		return nil, errors.New("PIOP: canonical Q kernel: empty transcript geometry")
	}
	want, err := canonicalRadixQMatrixByteLen(rows, cols, q)
	if err != nil {
		return nil, err
	}
	if len(payload) != want {
		return nil, fmt.Errorf("PIOP: canonical Q kernel: transcript payload bytes=%d want=%d", len(payload), want)
	}
	domain, err := protocolid.SemanticFrame(protocolid.SemanticQKernel)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical Q kernel frame: %w", err)
	}
	codecProfile, err := canonicalProofCodecProfileBytes()
	if err != nil {
		return nil, err
	}
	out := appendLengthPrefixed(nil, domain)
	out = appendLengthPrefixed(out, codecProfile)
	var geometry [32]byte
	binary.BigEndian.PutUint64(geometry[0:8], q)
	binary.BigEndian.PutUint64(geometry[8:16], uint64(rows))
	binary.BigEndian.PutUint64(geometry[16:24], uint64(cols))
	binary.BigEndian.PutUint64(geometry[24:32], uint64(len(omega)))
	out = appendLengthPrefixed(out, geometry[:])
	out = appendLengthPrefixed(out, payload)
	return out, nil
}
