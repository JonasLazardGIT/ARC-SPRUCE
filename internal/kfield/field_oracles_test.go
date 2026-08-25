package kfield

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// newUncheckedForTest constructs structurally valid fields for arithmetic
// differential tests. Production code accepts only irreducibility-checked
// maintained profiles through New or SmallWoodFieldProfile.Validate.
func newUncheckedForTest(q uint64, theta int, chi []uint64) (*Field, error) {
	field, _, err := prepareField(q, theta, chi)
	return field, err
}

// findIrreducibleForTest generates independent test fixtures. Runtime profiles
// use the three pinned, validated irreducible polynomials in profile.go.
func findIrreducibleForTest(theta int, entropy io.Reader) ([]uint64, error) {
	const q = testQ
	if q == 0 || theta <= 0 {
		return nil, fmt.Errorf("kfield: invalid q or theta")
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	const maxTries = 1 << 16
	for range maxTries {
		chi := make([]uint64, theta+1)
		chi[theta] = 1 % q
		constant, err := randUint64ModExact(entropy, q-1)
		if err != nil {
			return nil, fmt.Errorf("kfield: sample irreducible constant coefficient: %w", err)
		}
		chi[0] = 1 + constant
		for i := 1; i < theta; i++ {
			coefficient, err := randUint64ModExact(entropy, q)
			if err != nil {
				return nil, fmt.Errorf("kfield: sample irreducible coefficient %d: %w", i, err)
			}
			chi[i] = coefficient
		}
		if isIrreducible(q, chi) {
			return chi, nil
		}
	}
	return nil, errors.New("kfield: failed to find irreducible polynomial")
}
