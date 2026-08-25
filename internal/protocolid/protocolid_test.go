package protocolid

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestFrameBindsEveryIdentityField(t *testing.T) {
	base := Binding{
		ProfileID:      "bq96-32-size",
		ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Phase:          PhaseIssuance,
		Relation:       RelationIntGenISIS,
		Layout:         LayoutIntGenISISSemanticMessage,
		Round:          2,
		HasRound:       true,
	}
	want, err := Frame(ComponentFiatShamir, PurposeRound, base)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []Binding{base, base, base, base}
	mutations[0].ProfileID = "bq96-32-speed"
	mutations[1].ManifestDigest = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	mutations[2].Phase = PhaseShowing
	mutations[3].Round = 3
	for i, mutation := range mutations {
		got, frameErr := Frame(ComponentFiatShamir, PurposeRound, mutation)
		if frameErr != nil {
			t.Fatalf("mutation %d: %v", i, frameErr)
		}
		if bytes.Equal(got, want) {
			t.Fatalf("mutation %d did not change domain frame", i)
		}
	}
}

func TestFrameRejectsIncompleteOrFreeFormIdentity(t *testing.T) {
	valid := Binding{
		ProfileID:      "wf128-balanced",
		ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Phase:          PhaseShowing,
		Relation:       RelationIntGenISIS,
		Layout:         LayoutIntGenISISSemanticMessage,
	}
	for _, test := range []struct {
		component Component
		purpose   Purpose
		binding   Binding
	}{
		{Component("custom"), PurposeRound, valid},
		{ComponentFiatShamir, Purpose("custom"), valid},
		{ComponentFiatShamir, PurposeRound, Binding{}},
		{ComponentFiatShamir, PurposeRound, func() Binding { value := valid; value.Relation = "custom"; return value }()},
		{ComponentFiatShamir, PurposeRound, func() Binding { value := valid; value.Layout = "custom"; return value }()},
	} {
		if _, err := Frame(test.component, test.purpose, test.binding); err == nil {
			t.Fatal("non-canonical domain identity accepted")
		}
	}
}

func TestAppendFrameMatchesFrameAndPreservesPrefix(t *testing.T) {
	binding := Binding{
		ProfileID:      "bq128-64-balanced",
		ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Phase:          PhaseShowing,
		Relation:       RelationIntGenISIS,
		Layout:         LayoutIntGenISISSemanticMessage,
	}
	want, err := Frame(ComponentMerkle, PurposeNode, binding)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte{0xaa, 0xbb}
	got, err := AppendFrame(append([]byte(nil), prefix...), ComponentMerkle, PurposeNode, binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(prefix)], prefix) || !bytes.Equal(got[len(prefix):], want) {
		t.Fatalf("AppendFrame mismatch")
	}
}

func TestSemanticFrameUsesClosedKinds(t *testing.T) {
	public, err := SemanticFrame(SemanticPublicParameters)
	if err != nil {
		t.Fatal(err)
	}
	key, err := SemanticFrame(SemanticVerifierKey)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(public, key) {
		t.Fatal("distinct semantic kinds produced the same frame")
	}
	if _, err := SemanticFrame(SemanticKind("custom")); err == nil {
		t.Fatal("free-form semantic kind was accepted")
	}
	const wantPublic = "000000067370727563650000000873656d616e746963000000117075626c69632d706172616d6574657273"
	if got := hex.EncodeToString(public); got != wantPublic {
		t.Fatalf("semantic frame=%s want unversioned fixture %s", got, wantPublic)
	}
}
