package piop

import (
	"crypto/rand"
	"io"
)

// proofEntropy resolves the explicitly injected, proof-local entropy source.
// A nil reader preserves production behavior by selecting crypto/rand.Reader.
func proofEntropy(random io.Reader) io.Reader {
	if random == nil {
		return rand.Reader
	}
	return random
}
