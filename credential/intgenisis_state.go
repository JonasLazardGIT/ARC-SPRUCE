package credential

import (
	"fmt"
	"slices"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

// IntGenISISState is the live credential witness/state for the committed-message
// protocol. It intentionally does not include c, T, r0/r1, holder/issuer split
// randomness, or LHL metadata.
type IntGenISISState struct {
	Schema               string    `json:"schema"`
	ProfileID            ProfileID `json:"profile_id"`
	PrimitiveProfileID   string    `json:"primitive_profile_id"`
	PRFProfile           string    `json:"prf_profile"`
	TranscriptMode       string    `json:"transcript_mode"`
	ManifestDigest       string    `json:"manifest_digest"`
	RelationID           string    `json:"relation_id"`
	LayoutID             string    `json:"layout_id"`
	M                    [][]int64 `json:"M"`
	MAttr                [][]int64 `json:"m"`
	K                    [][]int64 `json:"k"`
	S                    [][]int64 `json:"s"`
	E                    [][]int64 `json:"e"`
	MuSig                [][]int64 `json:"mu_sig"`
	X0                   [][]int64 `json:"x0"`
	X1                   [][]int64 `json:"x1"`
	SigS1                []int64   `json:"sig_s1"`
	SigS2                []int64   `json:"sig_s2"`
	RingDegree           int       `json:"ring_degree"`
	PackedNCols          int       `json:"packed_ncols"`
	CredentialPublicPath string    `json:"credential_public_path"`
	HashRelation         string    `json:"hash_relation"`
	BPath                string    `json:"b_path"`
	PRFParamsPath        string    `json:"prf_params_path"`
	NTRUPublic           [][]int64 `json:"ntru_public"`
	SignatureBound       int64     `json:"signature_bound"`
}

func (st IntGenISISState) validate() error {
	if st.Schema != protocolid.CredentialStateSchema {
		return artifactSchemaError("IntGenISIS credential-state", st.Schema, protocolid.CredentialStateSchema)
	}
	manifest, ok := LookupProfile(st.ProfileID)
	if !ok {
		return fmt.Errorf("unknown profile %q", st.ProfileID)
	}
	profile, ok := LookupIntGenISISProfile(st.PrimitiveProfileID)
	if !ok || st.PrimitiveProfileID != manifest.PrimitiveProfileID {
		return fmt.Errorf("credential-state primitive profile mismatch")
	}
	if st.RingDegree != profile.N {
		return fmt.Errorf("ring_degree=%d want %d", st.RingDegree, profile.N)
	}
	if st.PRFProfile == "" || st.TranscriptMode == "" || st.ManifestDigest == "" || st.RelationID == "" || st.LayoutID == "" {
		return fmt.Errorf("incomplete IntGenISIS state profile binding")
	}
	manifestDigest, err := ProfileManifestDigest(manifest)
	if err != nil {
		return fmt.Errorf("digest credential-state profile manifest: %w", err)
	}
	if st.PRFProfile != manifest.PRFProfile || st.TranscriptMode != manifest.Showing.TranscriptMode ||
		st.ManifestDigest != manifestDigest || st.RelationID != manifest.RelationID || st.LayoutID != manifest.LayoutID {
		return fmt.Errorf("IntGenISIS state profile manifest mismatch")
	}
	if st.PRFParamsPath != manifest.PRFParamsPath {
		return fmt.Errorf("state prf_params_path=%q does not match profile path %q", st.PRFParamsPath, manifest.PRFParamsPath)
	}
	if st.PackedNCols != manifest.Showing.NCols {
		return fmt.Errorf("state packed_ncols=%d does not match profile showing ncols=%d", st.PackedNCols, manifest.Showing.NCols)
	}
	if st.CredentialPublicPath == "" {
		return fmt.Errorf("missing credential_public_path")
	}
	if err := ValidateHashRelation(st.HashRelation); err != nil {
		return err
	}
	if st.BPath == "" {
		return fmt.Errorf("missing b_path")
	}
	if len(st.M) != profile.EllM {
		return fmt.Errorf("m rows=%d want ell_M=%d", len(st.M), profile.EllM)
	}
	if len(st.MAttr) != profile.EllM {
		return fmt.Errorf("m rows=%d want ell_M=%d", len(st.MAttr), profile.EllM)
	}
	if len(st.K) != profile.EllM {
		return fmt.Errorf("k rows=%d want ell_M=%d", len(st.K), profile.EllM)
	}
	if len(st.S) != profile.KS {
		return fmt.Errorf("s rows=%d want k_s=%d", len(st.S), profile.KS)
	}
	if len(st.E) != profile.NC {
		return fmt.Errorf("e rows=%d want n_c=%d", len(st.E), profile.NC)
	}
	if len(st.MuSig) != profile.EllMuSig {
		return fmt.Errorf("mu_sig rows=%d want %d", len(st.MuSig), profile.EllMuSig)
	}
	if len(st.X0) != profile.EllX0 {
		return fmt.Errorf("x0 rows=%d want %d", len(st.X0), profile.EllX0)
	}
	if len(st.X1) != profile.EllX1 {
		return fmt.Errorf("x1 rows=%d want %d", len(st.X1), profile.EllX1)
	}
	for name, rows := range map[string][][]int64{
		"M":      st.M,
		"m":      st.MAttr,
		"k":      st.K,
		"s":      st.S,
		"e":      st.E,
		"mu_sig": st.MuSig,
		"x0":     st.X0,
		"x1":     st.X1,
	} {
		for i := range rows {
			if len(rows[i]) != profile.N {
				return fmt.Errorf("%s[%d] coefficient length=%d want %d", name, i, len(rows[i]), profile.N)
			}
		}
	}
	layout, err := DefaultSemanticMessageLayout(profile, 8)
	if err != nil {
		return err
	}
	if err := ValidateSemanticMessage(layout, SemanticMessage{M: st.M, MAttr: st.MAttr, K: st.K}); err != nil {
		return fmt.Errorf("semantic message: %w", err)
	}
	if err := validateBoundedIntGenISISRows("s", st.S, IntGenISISLiveBound); err != nil {
		return err
	}
	if err := validateBoundedIntGenISISRows("e", st.E, IntGenISISLiveBound); err != nil {
		return err
	}
	for name, rows := range map[string][][]int64{
		"mu_sig": st.MuSig,
		"x0":     st.X0,
		"x1":     st.X1,
	} {
		if err := validateBoundedIntGenISISRows(name, rows, profile.HashInputBound); err != nil {
			return err
		}
	}
	if len(st.SigS1) != profile.N {
		return fmt.Errorf("sig_s1 coefficient length=%d want %d", len(st.SigS1), profile.N)
	}
	if len(st.SigS2) != profile.N {
		return fmt.Errorf("sig_s2 coefficient length=%d want %d", len(st.SigS2), profile.N)
	}
	if st.SignatureBound <= 0 {
		return fmt.Errorf("signature_bound=%d must be positive", st.SignatureBound)
	}
	if uint64(st.SignatureBound) != manifest.NTRUBeta {
		return fmt.Errorf("signature_bound=%d want profile NTRU beta=%d", st.SignatureBound, manifest.NTRUBeta)
	}
	if err := validateBoundedIntGenISISRows("signature", [][]int64{st.SigS1, st.SigS2}, st.SignatureBound); err != nil {
		return err
	}
	if len(st.NTRUPublic) != 1 || len(st.NTRUPublic[0]) != profile.N {
		return fmt.Errorf("ntru_public dimensions=%dx? want 1x%d", len(st.NTRUPublic), profile.N)
	}
	if err := validateIntGenISISCenteredRows("ntru_public", st.NTRUPublic); err != nil {
		return err
	}
	return nil
}

func (st IntGenISISState) ValidateProfile(public PublicParams, profile Profile) error {
	if err := st.validate(); err != nil {
		return err
	}
	if err := (&public).validate(); err != nil {
		return err
	}
	if err := public.ValidateProfile(profile); err != nil {
		return err
	}
	if st.ProfileID != public.ProfileID || st.PrimitiveProfileID != public.PrimitiveProfileID ||
		st.PRFProfile != public.PRFProfile || st.TranscriptMode != public.TranscriptMode || st.ManifestDigest != public.ManifestDigest ||
		st.RelationID != public.RelationID || st.LayoutID != public.LayoutID {
		return fmt.Errorf("credential state and public parameter profile bindings differ")
	}
	if st.RingDegree != public.RingDegree || st.HashRelation != public.HashRelation || st.BPath != public.BPath {
		return fmt.Errorf("credential state and public parameter primitive bindings differ")
	}
	return nil
}

// ValidateAgainst verifies the complete persisted credential/public/verifier
// key identity. It must be called before the state is used for showing.
func (st IntGenISISState) ValidateAgainst(public PublicParams, key IntGenISISVerifierKey) error {
	profile, ok := LookupProfile(public.ProfileID)
	if !ok {
		return fmt.Errorf("unknown public parameter profile_id %q", public.ProfileID)
	}
	if err := st.ValidateProfile(public, profile); err != nil {
		return err
	}
	if err := key.ValidateAgainst(public); err != nil {
		return err
	}
	if st.SignatureBound != key.SignatureBound || len(st.NTRUPublic) != len(key.NTRUPublic) {
		return fmt.Errorf("credential state and verifier key signature bindings differ")
	}
	for i := range st.NTRUPublic {
		if !slices.Equal(st.NTRUPublic[i], key.NTRUPublic[i]) {
			return fmt.Errorf("credential state and verifier key NTRU public keys differ")
		}
	}
	return nil
}

func validateBoundedIntGenISISRows(name string, rows [][]int64, bound int64) error {
	if bound <= 0 {
		return fmt.Errorf("invalid %s bound %d", name, bound)
	}
	for i := range rows {
		for j, v := range rows[i] {
			if v < -bound || v > bound {
				return fmt.Errorf("%s[%d][%d]=%d outside [-%d,%d]", name, i, j, v, bound, bound)
			}
		}
	}
	return nil
}
