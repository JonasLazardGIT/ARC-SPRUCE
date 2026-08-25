package credential

const (
	IntGenISISPrimitiveTernary1024 = "intgenisis-ternary-n1024"

	IntGenISISSharedModulusQ = 1017857
	// IntGenISISHashInputBound is the coefficient bound for the BB-tran
	// issuer inputs mu_sig, x0, and x1.
	IntGenISISHashInputBound int64 = 1
)

// IntGenISISProfile records the committed-message / MLWE-hiding dimensions.
// B is the live coefficient bound for the all-ternary M, s, and e opening.
type IntGenISISProfile struct {
	Name                 string
	N                    int
	Q                    uint64
	EllM                 int
	KS                   int
	NC                   int
	B                    int64
	EllMuSig             int
	EllX0                int
	EllX1                int
	HashInputBound       int64
	SignaturePreimageLen int
	MLWEHidingBits       float64
	MSISBindingBits      float64
	CommitmentSecurity   IntGenISISCommitmentSecurity
}

func ternary1024IntGenISISProfile() IntGenISISProfile {
	security := ternary1024IntGenISISCommitmentSecurity()
	return IntGenISISProfile{
		Name:                 IntGenISISPrimitiveTernary1024,
		N:                    1024,
		Q:                    IntGenISISSharedModulusQ,
		EllM:                 1,
		KS:                   1,
		NC:                   1,
		B:                    1,
		EllMuSig:             1,
		EllX0:                1,
		EllX1:                1,
		HashInputBound:       IntGenISISHashInputBound,
		SignaturePreimageLen: 2,
		MLWEHidingBits:       security.MLWEHidingBits,
		MSISBindingBits:      security.MSISBindingBits,
		CommitmentSecurity:   security,
	}
}

func LookupIntGenISISProfile(name string) (IntGenISISProfile, bool) {
	switch name {
	case IntGenISISPrimitiveTernary1024:
		return ternary1024IntGenISISProfile(), true
	default:
		return IntGenISISProfile{}, false
	}
}

func LookupIntGenISISProfileByRingDegree(n int) (IntGenISISProfile, bool) {
	profile := ternary1024IntGenISISProfile()
	if profile.N == n {
		return profile, true
	}
	return IntGenISISProfile{}, false
}
