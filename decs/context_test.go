package decs

import (
	"bytes"
	"testing"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

func TestCommitmentIdentitySeparatesProfilesAndPhases(t *testing.T) {
	base := testCommitmentContext(CommitmentRoleMain, 0x39)
	otherProfile := base
	otherProfile.Identity.ProfileID = "bq96-32-speed"
	otherProfile.Identity.ManifestDigest = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	otherPhase := base
	otherPhase.Identity.Phase = protocolid.PhaseShowing
	pvals := []uint64{1, 2, 3}
	mvals := []uint64{4, 5}
	tape := bytes.Repeat([]byte{0xa7}, 16)
	want, err := hashLeafWith(sha3.NewShake256(), base, 7, 19, 1017857, pvals, mvals, tape, 32)
	if err != nil {
		t.Fatal(err)
	}
	for name, context := range map[string]CommitmentContext{
		"profile": otherProfile,
		"phase":   otherPhase,
	} {
		got, err := hashLeafWith(sha3.NewShake256(), context, 7, 19, 1017857, pvals, mvals, tape, 32)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, want) {
			t.Fatalf("%s mutation did not change leaf commitment", name)
		}
	}
}

func TestCommitmentContextRejectsIncompleteIdentity(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 1)
	ctx.Identity.ManifestDigest = ""
	if err := ctx.Validate(); err == nil {
		t.Fatal("incomplete identity accepted")
	}
	if _, err := commitmentFramePrefix(protocolid.ComponentDECS, protocolid.PurposeLeaf, ctx); err == nil {
		t.Fatal("incomplete identity produced a hash frame")
	}
	if _, err := hashLeafWith(sha3.NewShake256(), ctx, 0, 1, 12289, []uint64{1}, []uint64{2}, bytes.Repeat([]byte{3}, 16), 16); err == nil {
		t.Fatal("incomplete identity produced a leaf hash")
	}
}

func TestCommitmentFrameRejectsFreeFormComponentAndPurpose(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 1)
	if _, err := commitmentFramePrefix(protocolid.Component("custom"), protocolid.PurposeLeaf, ctx); err == nil {
		t.Fatal("free-form component produced a hash frame")
	}
	if _, err := commitmentFramePrefix(protocolid.ComponentDECS, protocolid.Purpose("custom"), ctx); err == nil {
		t.Fatal("free-form purpose produced a hash frame")
	}
}

func TestCommitmentContextRejectsUnregisteredRole(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRole("unregistered"), 1)
	if err := ctx.Validate(); err == nil {
		t.Fatal("unregistered commitment role accepted")
	}
}

func TestCachedLeafFramePrefixIsByteExact(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x5a)
	pvals := []uint64{1, 2, 3, 101}
	mvals := []uint64{5, 8, 13}
	tape := bytes.Repeat([]byte{0x7c}, 16)
	prefix, err := leafFramePrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := appendLeafFrameSuffix(append([]byte(nil), prefix...), 123, 456, 12289, pvals, mvals, tape)
	got := frameLeafWithPrefixInto(nil, prefix, 123, 456, 12289, pvals, mvals, tape)
	if !bytes.Equal(got, want) {
		t.Fatal("cached prefix changed leaf frame")
	}
}
