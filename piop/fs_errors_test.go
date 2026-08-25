package piop

import (
	"bytes"
	"errors"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

type fixedWidthTestXOF struct{ width int }

func (x fixedWidthTestXOF) Expand(...[]byte) []byte { return make([]byte, x.width) }

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("test entropy failure")
}

func testFSIdentity(t *testing.T) (protocolid.Binding, credential.PhaseParameters) {
	t.Helper()
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing test profile")
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatalf("digest test profile: %v", err)
	}
	return protocolid.Binding{
		ProfileID:      string(profile.ID),
		ManifestDigest: manifestDigest,
		Phase:          protocolid.PhaseIssuance,
		Relation:       profile.RelationID,
		Layout:         profile.LayoutID,
	}, profile.Issuance
}

func newTestFS(t *testing.T) *fsTranscript {
	t.Helper()
	identity, phase := testFSIdentity(t)
	xof, err := newShake256XOF(phase.FSOutputBits / 8)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := newFSChecked(xof, make([]byte, phase.SaltBits/8), fsParams{
		Lambda: 256, Kappa: phase.Kappa, OutputBits: phase.FSOutputBits, Identity: identity,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestFiatShamirConstructionFailsClosed(t *testing.T) {
	identity, phase := testFSIdentity(t)
	valid := fsParams{Lambda: 256, Kappa: phase.Kappa, OutputBits: phase.FSOutputBits, Identity: identity}
	salt := make([]byte, phase.SaltBits/8)
	xof, err := newShake256XOF(phase.FSOutputBits / 8)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := newShake256XOF(0); err == nil {
		t.Fatal("accepted zero SHAKE-256 output width")
	}
	if _, err := newFSChecked(nil, salt, valid); err == nil {
		t.Fatal("accepted nil xof")
	}
	if _, err := newFSChecked(fixedWidthTestXOF{width: phase.FSOutputBits / 8}, salt, valid); err == nil {
		t.Fatal("accepted an unsupported xof implementation")
	}
	if _, err := newFSChecked(xof, salt, fsParams{
		Kappa: phase.Kappa, OutputBits: phase.FSOutputBits, Identity: identity,
	}); err == nil {
		t.Fatal("accepted zero security parameter")
	}
	wrongKappa := valid
	wrongKappa.Kappa[0]++
	if _, err := newFSChecked(xof, salt, wrongKappa); err == nil {
		t.Fatal("accepted a non-profile grinding vector")
	}
	if _, err := newFSChecked(xof, salt[:len(salt)-1], valid); err == nil {
		t.Fatal("accepted an undersized salt")
	}
	preBound := valid
	preBound.Identity.Round, preBound.Identity.HasRound = 0, true
	if _, err := newFSChecked(xof, salt, preBound); err == nil {
		t.Fatal("accepted an initialization identity carrying a round")
	}
	wrongWidthXOF, err := newShake256XOF(phase.FSOutputBits/8 + 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newFSChecked(wrongWidthXOF, salt, valid); err == nil {
		t.Fatal("accepted an xof whose width disagrees with the profile")
	}
}

func TestFiatShamirRuntimeErrorsDoNotPanic(t *testing.T) {
	fs := newTestFS(t)
	if _, _, err := fs.grindAndDerive(-1, nil); err == nil {
		t.Fatal("accepted negative Fiat-Shamir round")
	}
	if _, _, err := fs.grindAndDerive(4, nil); err == nil {
		t.Fatal("accepted out-of-range Fiat-Shamir round")
	}
	if _, _, err := fs.grindAndDerive(1, nil); err == nil {
		t.Fatal("accepted round 2 without a round-1 digest")
	}
	if _, err := fs.expandRoundAt(1, nil, 0); err == nil {
		t.Fatal("replayed round 2 without a round-1 digest")
	}

	badXOF := newTestFS(t)
	badXOF.xof = fixedWidthTestXOF{width: 1}
	if _, _, err := badXOF.grindAndDerive(0, nil); err == nil {
		t.Fatal("accepted a short custom-xof response")
	}
}

func TestFiatShamirExpansionUsesClosedPurposesAndRounds(t *testing.T) {
	identity, _ := testFSIdentity(t)
	parallel, err := newFSRNGForBinding(identity, protocolid.PurposeParallelChallenge, []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	aggregate, err := newFSRNGForBinding(identity, protocolid.PurposeAggregateChallenge, []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	parallelWord, err := parallel.nextU64()
	if err != nil {
		t.Fatal(err)
	}
	aggregateWord, err := aggregate.nextU64()
	if err != nil {
		t.Fatal(err)
	}
	if parallelWord == aggregateWord {
		t.Fatal("distinct typed expansion purposes produced the same first word")
	}
	if _, err := newFSRNGForBinding(identity, protocolid.Purpose("free-form"), nil); err == nil {
		t.Fatal("accepted a free-form Fiat-Shamir expansion purpose")
	}
	identity.Round, identity.HasRound = 3, true
	if _, err := newFSRNGForBinding(identity, protocolid.PurposeGamma, nil); err == nil {
		t.Fatal("accepted a purpose whose round conflicts with the identity")
	}
}

func TestProofEntropyFailurePropagates(t *testing.T) {
	if _, err := randUint64Mod(credential.IntGenISISSharedModulusQ, failingEntropyReader{}); err == nil {
		t.Fatal("proof-local entropy failure was ignored")
	}
	first, err := randUint64Mod(257, bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	second, err := randUint64Mod(257, bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("identical explicit entropy did not reproduce the sample")
	}
}
