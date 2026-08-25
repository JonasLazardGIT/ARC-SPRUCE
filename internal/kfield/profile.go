package kfield

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

// SmallWoodFieldProfile fixes the public extension-field representation used by
// a maintained SPRUCE profile. Chi and OmegaExtra are public parameters,
// not prover messages.
type SmallWoodFieldProfile struct {
	ID         string
	Q          uint64
	Theta      int
	Chi        []uint64
	OmegaExtra []uint64
}

// The four adopted extension fields are pinned so production and replay never
// depend on a runtime polynomial search.
var maintainedSmallWoodFieldProfiles = map[int]SmallWoodFieldProfile{
	6: {
		ID:         "spruce-smallwood-field-q1017857-theta6",
		Q:          1017857,
		Theta:      6,
		Chi:        []uint64{663400, 832985, 260110, 757556, 343454, 973663, 1},
		OmegaExtra: []uint64{0, 1, 0, 0, 0, 0},
	},
	7: {
		ID:         "spruce-smallwood-field-q1017857-theta7",
		Q:          1017857,
		Theta:      7,
		Chi:        []uint64{49511, 605798, 1011086, 298165, 784035, 318036, 988668, 1},
		OmegaExtra: []uint64{0, 1, 0, 0, 0, 0, 0},
	},
	10: {
		ID:         "spruce-smallwood-field-q1017857-theta10",
		Q:          1017857,
		Theta:      10,
		Chi:        []uint64{955953, 985495, 67291, 70138, 874838, 262845, 769156, 742053, 870709, 54310, 1},
		OmegaExtra: []uint64{0, 1, 0, 0, 0, 0, 0, 0, 0, 0},
	},
	13: {
		ID:         "spruce-smallwood-field-q1017857-theta13",
		Q:          1017857,
		Theta:      13,
		Chi:        []uint64{777055, 285165, 586444, 160122, 744293, 493165, 52877, 374, 294588, 681342, 909625, 1001025, 521378, 1},
		OmegaExtra: []uint64{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	},
}

// LookupSmallWoodFieldProfile returns a defensive copy of a maintained
// public field profile.
func LookupSmallWoodFieldProfile(q uint64, theta int) (SmallWoodFieldProfile, bool) {
	p, ok := maintainedSmallWoodFieldProfiles[theta]
	if !ok || p.Q != q {
		return SmallWoodFieldProfile{}, false
	}
	p.Chi = append([]uint64(nil), p.Chi...)
	p.OmegaExtra = append([]uint64(nil), p.OmegaExtra...)
	return p, true
}

// Validate checks the public field, the fixed extra support point, and its
// separation from the witness support. It returns the checked field so callers
// do not need to repeat the irreducibility test.
func (p SmallWoodFieldProfile) Validate(omega []uint64) (*Field, Elem, error) {
	if p.ID == "" {
		return nil, Elem{}, fmt.Errorf("kfield: invalid field profile header")
	}
	if p.Q == 0 || p.Theta <= 1 || len(p.Chi) != p.Theta+1 || len(p.OmegaExtra) != p.Theta {
		return nil, Elem{}, fmt.Errorf("kfield: invalid field profile dimensions")
	}
	field, err := New(p.Q, p.Theta, p.Chi)
	if err != nil {
		return nil, Elem{}, fmt.Errorf("kfield: validate profile chi: %w", err)
	}
	extra := field.Phi(p.OmegaExtra)
	for _, w := range omega {
		if equalElem(field, extra, field.EmbedF(w%p.Q)) {
			return nil, Elem{}, fmt.Errorf("kfield: omega-extra collides with witness support")
		}
	}
	return field, extra, nil
}

func equalElem(f *Field, a, b Elem) bool {
	if f == nil || len(a.Limb) != f.Theta || len(b.Limb) != f.Theta {
		return false
	}
	for i := 0; i < f.Theta; i++ {
		if a.Limb[i]%f.Q != b.Limb[i]%f.Q {
			return false
		}
	}
	return true
}

// CanonicalBytes is the unique manifest/transcript encoding of the profile.
func (p SmallWoodFieldProfile) CanonicalBytes() []byte {
	out := make([]byte, 0, 64+8*(len(p.Chi)+len(p.OmegaExtra)))
	appendU64 := func(v uint64) {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], v)
		out = append(out, buf[:]...)
	}
	appendU64(uint64(len(p.ID)))
	out = append(out, p.ID...)
	appendU64(p.Q)
	appendU64(uint64(p.Theta))
	appendU64(uint64(len(p.Chi)))
	for _, v := range p.Chi {
		appendU64(v)
	}
	appendU64(uint64(len(p.OmegaExtra)))
	for _, v := range p.OmegaExtra {
		appendU64(v)
	}
	return out
}

// DigestHex returns a domain-separated SHAKE-256 digest of CanonicalBytes.
func (p SmallWoodFieldProfile) DigestHex(outLen int) (string, error) {
	if outLen <= 0 {
		return "", fmt.Errorf("kfield: invalid profile digest width %d", outLen)
	}
	h := sha3.NewShake256()
	_, _ = h.Write([]byte(protocolid.CanonicalLabelFieldProfile))
	_, _ = h.Write(p.CanonicalBytes())
	out := make([]byte, outLen)
	_, _ = h.Read(out)
	return hex.EncodeToString(out), nil
}
