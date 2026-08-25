package piop

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/sha3"
)

// FIPS 202 SHAKE256("", 512) is frozen here so changing toolchains or the
// architecture-specific backend cannot silently change any SPRUCE digest.
const shake256Empty512 = "46b9dd2b0ba88d13233b3feb743eeb24" +
	"3fcd52ea62b81b82b50c27646ed5762f" +
	"d75dc4ddd8c0f200cb05019d67b592f6" +
	"fc821c49479ab48640292eacb3b7c4be"

func TestSHAKE256BackendFIPS202AndProtocolWidths(t *testing.T) {
	want, err := hex.DecodeString(shake256Empty512)
	if err != nil {
		t.Fatal(err)
	}
	for _, outLen := range []int{21, 32, 33, 37, 49, 64} {
		h := sha3.NewShake256()
		got := make([]byte, outLen)
		if _, err := h.Read(got); err != nil {
			t.Fatalf("read %d-byte SHAKE output: %v", outLen, err)
		}
		if !bytes.Equal(got, want[:outLen]) {
			t.Fatalf("%d-byte SHAKE output changed: got %x want %x", outLen, got, want[:outLen])
		}
	}
}

func TestSHAKE256BackendCloneIsExact(t *testing.T) {
	prefix := sha3.NewShake256()
	if _, err := prefix.Write([]byte("SPRUCE/hardware-shake/clone\x00")); err != nil {
		t.Fatal(err)
	}
	left, right := prefix.Clone(), prefix.Clone()
	for _, h := range []sha3.ShakeHash{left, right} {
		if _, err := h.Write([]byte("shared suffix")); err != nil {
			t.Fatal(err)
		}
	}
	leftOutput, rightOutput := make([]byte, 49), make([]byte, 49)
	_, _ = left.Read(leftOutput)
	_, _ = right.Read(rightOutput)
	if !bytes.Equal(leftOutput, rightOutput) {
		t.Fatalf("cloned SHAKE states diverged: %x != %x", leftOutput, rightOutput)
	}
}
