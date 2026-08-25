package piop

import (
	"reflect"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func paramsTestBinding(t testing.TB) protocolid.Binding {
	t.Helper()
	profile, ok := credential.LookupProfile(credential.ProfileID("bq128-128-balanced"))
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
	}
}

func TestRetainedDomainPrefixStableAcrossNLeaves(t *testing.T) {
	const (
		q            = uint64(1054721)
		witnessNCols = 16
		lvcsNCols    = 96
		ell          = 18
	)
	identity := paramsTestBinding(t)
	prepared4096, omega4096, err := prepareRetainedDomain(identity, q, 4096, witnessNCols, lvcsNCols, ell)
	if err != nil {
		t.Fatalf("prepareRetainedDomain(4096): %v", err)
	}
	points4096 := prepared4096.CopyPoints()
	prepared8192, omega8192, err := prepareRetainedDomain(identity, q, 8192, witnessNCols, lvcsNCols, ell)
	if err != nil {
		t.Fatalf("prepareRetainedDomain(8192): %v", err)
	}
	points8192 := prepared8192.CopyPoints()
	if !reflect.DeepEqual(omega4096, omega8192) {
		t.Fatalf("bb_tran explicit omega should be stable across nLeaves")
	}
	prefixLen := lvcsNCols + ell
	if len(points4096) < prefixLen || len(points8192) < prefixLen {
		t.Fatalf("domain prefix too short: len4096=%d len8192=%d want >= %d", len(points4096), len(points8192), prefixLen)
	}
	if !reflect.DeepEqual(points4096[:prefixLen], points8192[:prefixLen]) {
		t.Fatalf("bb_tran explicit prefix should be stable across nLeaves")
	}
}

func TestPreparedExplicitDomainCacheReusesImmutableDomain(t *testing.T) {
	const (
		q            = uint64(1054721)
		nLeaves      = 5003
		witnessNCols = 16
		lvcsNCols    = 41
		ell          = 10
	)
	identity := paramsTestBinding(t)
	first, omega, err := prepareRetainedDomain(identity, q, nLeaves, witnessNCols, lvcsNCols, ell)
	if err != nil {
		t.Fatal(err)
	}
	wantFirst := omega[0]
	omega[0] ^= 1
	second, secondOmega, err := prepareRetainedDomain(identity, q, nLeaves, witnessNCols, lvcsNCols, ell)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("prepared explicit domain was rebuilt instead of reused")
	}
	if secondOmega[0] != wantFirst {
		t.Fatal("caller mutation poisoned cached witness omega")
	}
}
