package decs

import (
	"encoding/binary"
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

// deriveGamma is the independent challenge expander used by DECS tests. The
// retained credential protocol derives this matrix in its Fiat-Shamir layer,
// so it is deliberately not part of the production DECS API.
func deriveGamma(ctx CommitmentContext, rootHash []byte, eta, rows int, modulus uint64) ([][]uint64, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if !IsSupportedHashBytes(len(rootHash)) {
		return nil, fmt.Errorf("decs: invalid root width %d", len(rootHash))
	}
	if eta <= 0 || rows <= 0 || modulus < 2 {
		return nil, fmt.Errorf("decs: invalid gamma dimensions eta=%d rows=%d modulus=%d", eta, rows, modulus)
	}
	out := make([][]uint64, eta)
	limit := (^uint64(0) / modulus) * modulus
	prefix, err := commitmentFramePrefix(protocolid.ComponentDECS, protocolid.PurposeGamma, ctx)
	if err != nil {
		return nil, err
	}
	prefix = appendLengthPrefixed(prefix, rootHash)
	input := make([]byte, len(prefix)+8)
	copy(input, prefix)
	hash := sha3.NewShake256()
	var counter uint64
	for row := 0; row < eta; row++ {
		out[row] = make([]uint64, rows)
		for column := 0; column < rows; column++ {
			for {
				binary.BigEndian.PutUint64(input[len(prefix):], counter)
				hash.Reset()
				_, _ = hash.Write(input)
				var encoded [8]byte
				_, _ = hash.Read(encoded[:])
				counter++
				value := binary.BigEndian.Uint64(encoded[:])
				if value < limit {
					out[row][column] = value % modulus
					break
				}
			}
		}
	}
	return out, nil
}
