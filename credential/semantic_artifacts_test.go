package credential

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func testRetainedArtifacts(t testing.TB, id ProfileID) (Profile, PublicParams, IntGenISISVerifierKey, IntGenISISState, IntGenISISStateCodecContext) {
	t.Helper()
	public := testProfilePublicParams(t, id)
	manifest, _ := LookupProfile(id)
	primitive, _ := LookupIntGenISISProfile(manifest.PrimitiveProfileID)
	publicDigest, err := PublicParamsDigest(public)
	if err != nil {
		t.Fatal(err)
	}
	key := IntGenISISVerifierKey{
		Schema:    protocolid.VerifierKeySchema,
		ProfileID: id, PrimitiveProfileID: manifest.PrimitiveProfileID,
		ManifestDigest: manifestDigestOrFatal(t, manifest), RelationID: manifest.RelationID, LayoutID: manifest.LayoutID,
		RingDegree: primitive.N, PublicParamsDigest: publicDigest,
		NTRUPublic: [][]int64{make([]int64, primitive.N)}, SignatureBound: int64(manifest.NTRUBeta),
	}
	if err := key.ValidateAgainst(public); err != nil {
		t.Fatal(err)
	}
	layout, err := DefaultSemanticMessageLayout(primitive, IntGenISISPRFPoseidonKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := EncodeSemanticMessage(layout, ZeroSemanticAttributes(layout), make([]int64, IntGenISISPRFKeyTritLen))
	if err != nil {
		t.Fatal(err)
	}
	state := IntGenISISState{
		Schema:    protocolid.CredentialStateSchema,
		ProfileID: id, PrimitiveProfileID: manifest.PrimitiveProfileID,
		PRFProfile: manifest.PRFProfile, TranscriptMode: manifest.Showing.TranscriptMode,
		ManifestDigest: manifestDigestOrFatal(t, manifest), RelationID: manifest.RelationID, LayoutID: manifest.LayoutID,
		M: semantic.M, MAttr: semantic.MAttr, K: semantic.K,
		S: zeroRows(primitive.KS, primitive.N), E: zeroRows(primitive.NC, primitive.N),
		MuSig: zeroRows(primitive.EllMuSig, primitive.N), X0: zeroRows(primitive.EllX0, primitive.N), X1: zeroRows(primitive.EllX1, primitive.N),
		SigS1: make([]int64, primitive.N), SigS2: make([]int64, primitive.N),
		RingDegree: primitive.N, PackedNCols: manifest.Showing.NCols,
		CredentialPublicPath: "credential_public.json", HashRelation: public.HashRelation, BPath: public.BPath,
		PRFParamsPath: manifest.PRFParamsPath, NTRUPublic: cloneInt64Rows(key.NTRUPublic), SignatureBound: key.SignatureBound,
	}
	ctx := IntGenISISStateCodecContext{Public: public, VerifierKey: key, PublicParamsPath: state.CredentialPublicPath}
	if err := state.ValidateAgainst(public, key); err != nil {
		t.Fatal(err)
	}
	return manifest, public, key, state, ctx
}

func TestRetainedArtifactsRejectSignatureBoundOutsideProfile(t *testing.T) {
	chdirForCredentialTest(t)
	manifest, public, key, state, _ := testRetainedArtifacts(t, ProfileID("bq128-64-speed"))
	validKey := key

	key.SignatureBound = int64(manifest.NTRUBeta) - 1
	if err := key.ValidateAgainst(public); err == nil {
		t.Fatal("verifier key accepted a signature bound outside the retained profile")
	}

	state.SignatureBound = int64(manifest.NTRUBeta) - 1
	if err := state.ValidateAgainst(public, validKey); err == nil {
		t.Fatal("credential state accepted a signature bound outside the retained profile")
	}
}

func TestCredentialBinaryLoadersRejectSymlinks(t *testing.T) {
	chdirForCredentialTest(t)
	_, public, key, state, stateCtx := testRetainedArtifacts(t, ProfileID("bq96-32-size"))
	dir := t.TempDir()

	statePath := filepath.Join(dir, "credential.state")
	if err := SaveIntGenISISState(statePath, state, stateCtx); err != nil {
		t.Fatal(err)
	}
	stateLink := filepath.Join(dir, "credential-state-link")
	if err := os.Symlink(filepath.Base(statePath), stateLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIntGenISISState(stateLink, stateCtx); !errors.Is(err, artifactio.ErrInvalidSource) {
		t.Fatalf("state symlink error=%v want ErrInvalidSource", err)
	}

	presentationCtx := IntGenISISPresentationCodecParameters{Public: public, VerifierKey: key}
	tagLen, _ := IntGenISISPRFProfileTagElements(public.PRFProfile)
	presentation := IntGenISISPresentation{
		Tag:            make([]int64, tagLen),
		CanonicalProof: append(append([]byte(nil), intGenISISCanonicalShowingProofHeader[:]...), 0),
	}
	presentationPath := filepath.Join(dir, "presentation.bin")
	if err := SaveIntGenISISPresentation(presentationPath, presentation, presentationCtx); err != nil {
		t.Fatal(err)
	}
	presentationLink := filepath.Join(dir, "presentation-link")
	if err := os.Symlink(filepath.Base(presentationPath), presentationLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIntGenISISPresentation(presentationLink, presentationCtx); !errors.Is(err, artifactio.ErrInvalidSource) {
		t.Fatalf("presentation symlink error=%v want ErrInvalidSource", err)
	}
}

func manifestDigestOrFatal(t testing.TB, profile Profile) string {
	t.Helper()
	digest, err := ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestRetainedStatePresentationAndUsageArtifacts(t *testing.T) {
	chdirForCredentialTest(t)
	_, public, key, state, stateCtx := testRetainedArtifacts(t, ProfileID("bq128-64-speed"))
	wire, err := marshalIntGenISISState(state, stateCtx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire[:len(intGenISISStateMagic)], intGenISISStateMagic[:]) {
		t.Fatal("state does not use semantic retained magic")
	}
	decoded, err := unmarshalIntGenISISState(wire, stateCtx)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ProfileID != state.ProfileID || !slices.Equal(decoded.SigS1, state.SigS1) {
		t.Fatal("state round-trip changed identity or witness")
	}
	bad := append([]byte(nil), wire...)
	bad[len(intGenISISStateMagic)-1] = 8
	if _, err := unmarshalIntGenISISState(bad, stateCtx); err == nil {
		t.Fatal("unsupported state magic was accepted")
	}

	presentationCtx := IntGenISISPresentationCodecParameters{Public: public, VerifierKey: key}
	tagLen, _ := IntGenISISPRFProfileTagElements(public.PRFProfile)
	proof := append(append([]byte(nil), intGenISISCanonicalShowingProofHeader[:]...), 0)
	presentation := IntGenISISPresentation{Tag: make([]int64, tagLen), CanonicalProof: proof}
	presentationWire, err := MarshalIntGenISISPresentation(presentation, presentationCtx)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalidLen := range []int{tagLen - 1, tagLen + 1} {
		invalid := presentation
		invalid.Tag = make([]int64, invalidLen)
		if _, err := MarshalIntGenISISPresentation(invalid, presentationCtx); err == nil || !strings.Contains(err.Error(), "tag lanes") {
			t.Fatalf("tag length=%d error=%v want exact-width rejection", invalidLen, err)
		}
	}
	invalidTag := presentation
	invalidTag.Tag = append([]int64(nil), presentation.Tag...)
	invalidTag.Tag[len(invalidTag.Tag)-1] = IntGenISISSharedModulusQ
	if _, err := MarshalIntGenISISPresentation(invalidTag, presentationCtx); err == nil || !strings.Contains(err.Error(), "not canonical") {
		t.Fatalf("noncanonical tag error=%v want rejection", err)
	}
	if !bytes.Equal(presentationWire[:len(intGenISISPresentationMagic)], intGenISISPresentationMagic[:]) {
		t.Fatal("presentation does not use semantic retained magic")
	}
	if _, err := unmarshalIntGenISISPresentation(presentationWire, presentationCtx); err != nil {
		t.Fatal(err)
	}
	if tagLen == 13 {
		spareBit := append([]byte(nil), presentationWire...)
		spareBit[len(intGenISISPresentationMagic)+packedFq20Len(tagLen)-1] |= 0x80
		if _, err := unmarshalIntGenISISPresentation(spareBit, presentationCtx); err == nil || !strings.Contains(err.Error(), "spare bit") {
			t.Fatalf("nonzero tag spare-bit error=%v want rejection", err)
		}
	}
	badProof := append([]byte(nil), proof...)
	badProof[8] = 'I'
	if _, err := MarshalIntGenISISPresentation(IntGenISISPresentation{Tag: presentation.Tag, CanonicalProof: badProof}, presentationCtx); err == nil || !strings.Contains(err.Error(), "SPRPROOFSH") {
		t.Fatalf("wrong proof-kind magic error=%v want showing-proof rejection", err)
	}

	holderPath := filepath.Join(t.TempDir(), "holder-usage.json")
	for _, nonce := range []uint8{9, 2} {
		if err := reserveIntGenISISNonce(holderPath, state, stateCtx, nonce); err != nil {
			t.Fatalf("reserve nonce %d: %v", nonce, err)
		}
	}
	usageBindings, err := deriveIntGenISISUsageBindings(state, stateCtx)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := loadIntGenISISHolderUsageState(holderPath, usageBindings)
	if err != nil {
		t.Fatal(err)
	}
	if holder.Schema != protocolid.HolderNonceUsageSchema || holder.ProfileID != state.ProfileID || holder.UsedNonceMask != (uint16(1)<<9)|(uint16(1)<<2) {
		t.Fatalf("unexpected holder usage identity: %+v", holder)
	}
	verifierPath := filepath.Join(t.TempDir(), "verifier-state.json")
	if err := checkAndMarkIntGenISISPresentation(verifierPath, presentation, presentationCtx); err != nil {
		t.Fatal(err)
	}
	if err := checkAndMarkIntGenISISPresentation(verifierPath, presentation, presentationCtx); err == nil {
		t.Fatal("replayed presentation tag was accepted")
	}
}

func TestCredentialStatePacksWholeMessageIn205CanonicalBytes(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, _, state, stateCtx := testRetainedArtifacts(t, ProfileID("bq128-64-speed"))
	wire, err := marshalIntGenISISState(state, stateCtx)
	if err != nil {
		t.Fatal(err)
	}
	if got := packedTernary243Len(1024); got != 205 {
		t.Fatalf("packed message bytes=%d want 205", got)
	}
	_, _, bindingWidth, err := validateIntGenISISStateContext(stateCtx)
	if err != nil {
		t.Fatal(err)
	}
	messageStart := len(intGenISISStateMagic) + 2*bindingWidth
	noncanonical := append([]byte(nil), wire...)
	noncanonical[messageStart] = 243
	if _, err := unmarshalIntGenISISState(noncanonical, stateCtx); err == nil || !strings.Contains(err.Error(), "not canonical base-243") {
		t.Fatalf("noncanonical message base-243 error=%v", err)
	}
	mutated := append([]byte(nil), wire...)
	mutated[messageStart+204] += 81 // nonzero fifth base-3 digit in a four-trit group
	if _, err := unmarshalIntGenISISState(mutated, stateCtx); err == nil || !strings.Contains(err.Error(), "nonzero spare digits") {
		t.Fatalf("noncanonical message spare digit error=%v", err)
	}
	if _, err := unmarshalIntGenISISState(append(append([]byte(nil), wire...), 0), stateCtx); err == nil || !strings.Contains(err.Error(), "want exactly") {
		t.Fatalf("trailing credential-state byte error=%v", err)
	}

	invalidMagic := append([]byte(nil), wire...)
	invalidMagic[0] ^= 1
	if _, err := unmarshalIntGenISISState(invalidMagic, stateCtx); err == nil {
		t.Fatal("invalid credential-state magic was accepted")
	}

	invalidSchema := state
	invalidSchema.Schema = "invalid"
	if _, err := marshalIntGenISISState(invalidSchema, stateCtx); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("invalid credential-state schema error=%v", err)
	}
}

func TestCredentialStateBindingExcludesRoutingPaths(t *testing.T) {
	chdirForCredentialTest(t)
	_, public, key, state, stateCtx := testRetainedArtifacts(t, ProfileID("bq96-96-balanced"))
	want, err := marshalIntGenISISState(state, stateCtx)
	if err != nil {
		t.Fatal(err)
	}

	relocatedPublic := public
	relocatedPublic.BPath = filepath.Join("relocated", "matrices", filepath.Base(public.BPath))
	relocatedState := state
	relocatedState.BPath = relocatedPublic.BPath
	relocatedState.CredentialPublicPath = filepath.Join("relocated", "public-parameters.json")
	relocatedContext := IntGenISISStateCodecContext{
		Public: relocatedPublic, VerifierKey: key,
		PublicParamsPath: relocatedState.CredentialPublicPath,
	}
	got, err := marshalIntGenISISState(relocatedState, relocatedContext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("routing-path relocation changed canonical credential-state bytes")
	}
}

func TestHashMatrixDigestPropagatesIntoVerifierKeyAndStateBindings(t *testing.T) {
	chdirForCredentialTest(t)
	_, public, key, state, stateContext := testRetainedArtifacts(t, ProfileID("bq96-96-balanced"))
	originalPublicDigest, err := PublicParamsDigest(public)
	if err != nil {
		t.Fatal(err)
	}
	mutated := public
	mutated.HashMatrixDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	if mutated.HashMatrixDigest == public.HashMatrixDigest {
		t.Fatal("test fixture unexpectedly uses the all-zero B digest")
	}
	mutatedPublicDigest, err := PublicParamsDigest(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if mutatedPublicDigest == originalPublicDigest {
		t.Fatal("changing the B semantic digest did not change the public-parameter binding")
	}
	if err := key.ValidateAgainst(mutated); err == nil {
		t.Fatal("verifier key accepted public parameters with a different B digest")
	}
	if err := state.ValidateAgainst(mutated, key); err == nil {
		t.Fatal("credential state accepted public parameters with a different B digest")
	}
	mutatedStateContext := stateContext
	mutatedStateContext.Public = mutated
	if _, err := deriveIntGenISISUsageBindings(state, mutatedStateContext); err == nil {
		t.Fatal("holder/replay usage bindings accepted public parameters with a different B digest")
	}
	presentationParams := IntGenISISPresentationCodecParameters{Public: mutated, VerifierKey: key}
	if _, _, _, err := validateIntGenISISPresentationCodecParameters(presentationParams); err == nil {
		t.Fatal("presentation codec parameters accepted public parameters with a different B digest")
	}
}

func TestRetainedJSONArtifactsRejectUnsupportedIdentity(t *testing.T) {
	chdirForCredentialTest(t)
	_, public, key, _, _ := testRetainedArtifacts(t, ProfileID("bq96-32-balanced"))
	dir := t.TempDir()
	publicPath := filepath.Join(dir, "public.json")
	publicBytes, err := MarshalPublicParams(public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, publicBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicParams(publicPath); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key.json")
	keyBytes, err := MarshalIntGenISISVerifierKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIntGenISISVerifierKey(keyPath); err != nil {
		t.Fatal(err)
	}
	unknownPublic := []byte(`{"schema":"spruce.public-parameters","unknown_field":1}`)
	if err := os.WriteFile(publicPath, unknownPublic, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicParams(publicPath); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown public-parameter field error=%v", err)
	}
	unknownKey := []byte(`{"schema":"spruce.verifier-key","unknown_field":1}`)
	if err := os.WriteFile(keyPath, unknownKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIntGenISISVerifierKey(keyPath); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown verifier-key field error=%v", err)
	}
}
