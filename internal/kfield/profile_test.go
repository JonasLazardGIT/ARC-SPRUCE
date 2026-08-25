package kfield

import "testing"

func TestMaintainedSmallWoodFieldProfiles(t *testing.T) {
	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	for _, theta := range []int{6, 7, 10, 13} {
		p, ok := LookupSmallWoodFieldProfile(1017857, theta)
		if !ok {
			t.Fatalf("missing theta=%d profile", theta)
		}
		field, extra, err := p.Validate(omega)
		if err != nil {
			t.Fatalf("theta=%d validate: %v", theta, err)
		}
		if len(extra.Limb) != theta || extra.Limb[1] != 1 {
			t.Fatalf("theta=%d omega-extra=%v", theta, extra.Limb)
		}
		if field.Q != p.Q || field.Theta != p.Theta || len(field.Chi) != theta+1 || field.Chi[theta] != 1 {
			t.Fatalf("theta=%d incompatible checked field: q=%d degree=%d chi=%v", theta, field.Q, field.Theta, field.Chi)
		}
		for _, w := range omega {
			if equalElem(field, extra, field.EmbedF(w)) {
				t.Fatalf("theta=%d omega-extra collided with %d", theta, w)
			}
		}
		if got, err := p.DigestHex((theta + 7) / 2); err != nil || got == "" {
			t.Fatalf("theta=%d digest=%q err=%v", theta, got, err)
		}
	}
}

func TestSmallWoodFieldProfileIdentities(t *testing.T) {
	for _, tc := range []struct {
		theta  int
		id     string
		digest string
	}{
		{6, "spruce-smallwood-field-q1017857-theta6", "86ebd6cca53ef98c3cedf9e6b382f750713cbb7cb8c2208009d7f074c9df026e"},
		{7, "spruce-smallwood-field-q1017857-theta7", "3d4536ceaf95160f036d607d4969bb02c8292586a66be1cb6333fdf74ae74358"},
		{10, "spruce-smallwood-field-q1017857-theta10", "6a48625d8dc30bad8444c810457c817ed96b3203abaf09b621b85f53673cafad"},
		{13, "spruce-smallwood-field-q1017857-theta13", "8e0b419068d9f8f4b71b504f2cd04c94c8084f16c8938e60a3031edcc4637b3b"},
	} {
		profile, ok := LookupSmallWoodFieldProfile(1017857, tc.theta)
		if !ok || profile.ID != tc.id {
			t.Fatalf("theta=%d identity=%q found=%v", tc.theta, profile.ID, ok)
		}
		first, err := profile.DigestHex(32)
		if err != nil {
			t.Fatalf("theta=%d digest: %v", tc.theta, err)
		}
		second, _ := profile.DigestHex(32)
		if first != tc.digest || second != tc.digest {
			t.Fatalf("theta=%d digest=%q/%q want %q", tc.theta, first, second, tc.digest)
		}
	}
	for _, theta := range []int{5, 8, 9, 11, 12, 14, 15, 16} {
		if _, ok := LookupSmallWoodFieldProfile(1017857, theta); ok {
			t.Fatalf("unadopted theta=%d remains executable", theta)
		}
	}
}

func TestSmallWoodFieldProfileDefensiveCopies(t *testing.T) {
	p, ok := LookupSmallWoodFieldProfile(1017857, 7)
	if !ok {
		t.Fatal("missing profile")
	}
	p.Chi[0] = 0
	p.OmegaExtra[1] = 0
	again, _ := LookupSmallWoodFieldProfile(1017857, 7)
	if again.Chi[0] == 0 || again.OmegaExtra[1] != 1 {
		t.Fatal("profile registry was mutated through returned slices")
	}
}
