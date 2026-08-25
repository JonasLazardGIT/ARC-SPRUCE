package credential

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

const (
	holderUsageKind   = "holder"
	verifierUsageKind = "verifier"
)

// holderUsageState is the target-only credential-local nonce ledger. Its
// bindings are configured-width SHAKE-256 values derived from the exact
// public parameters, verifier key, and canonical credential-state bytes. It is a
// local crash-safety record, not part of the presentation wire.
type holderUsageState struct {
	Schema                string    `json:"schema"`
	Kind                  string    `json:"kind"`
	ProfileID             ProfileID `json:"profile_id"`
	ManifestDigest        string    `json:"manifest_digest"`
	PublicBinding         string    `json:"public_binding"`
	VerifierKeyBinding    string    `json:"verifier_key_binding"`
	CredentialFingerprint string    `json:"credential_fingerprint"`
	UsedNonceMask         uint16    `json:"used_nonce_mask"`
}

// verifierUsageState is the target-only durable accepted-tag set. Tag
// identifiers are derived from the trusted codec parameters and never copied
// from presentation bytes.
type verifierUsageState struct {
	Schema             string          `json:"schema"`
	Kind               string          `json:"kind"`
	ProfileID          ProfileID       `json:"profile_id"`
	ManifestDigest     string          `json:"manifest_digest"`
	PublicBinding      string          `json:"public_binding"`
	VerifierKeyBinding string          `json:"verifier_key_binding"`
	AcceptedTags       map[string]bool `json:"accepted_tags"`
}

type intGenISISUsageBindings struct {
	public                PublicParams
	manifestDigest        string
	publicBinding         string
	verifierKeyBinding    string
	credentialFingerprint string
	bindingWidth          int
}

// intGenISISCredentialFingerprint derives the holder identifier from the
// canonical credential-state wire and its configured-width public/key bindings.
func intGenISISCredentialFingerprint(st IntGenISISState, ctx IntGenISISStateCodecContext) (string, error) {
	wire, err := marshalIntGenISISState(st, ctx)
	if err != nil {
		return "", fmt.Errorf("marshal canonical credential-state for fingerprint: %w", err)
	}
	fingerprint, err := intGenISISStateFingerprint(wire, ctx)
	if err != nil {
		return "", fmt.Errorf("fingerprint canonical credential-state: %w", err)
	}
	return fingerprint, nil
}

func deriveIntGenISISUsageBindings(st IntGenISISState, ctx IntGenISISStateCodecContext) (intGenISISUsageBindings, error) {
	profile, _, width, err := validateIntGenISISStateContext(ctx)
	if err != nil {
		return intGenISISUsageBindings{}, err
	}
	publicBinding, keyBinding, err := intGenISISStateBindings(ctx.Public, ctx.VerifierKey, width)
	if err != nil {
		return intGenISISUsageBindings{}, err
	}
	fingerprint, err := intGenISISCredentialFingerprint(st, ctx)
	if err != nil {
		return intGenISISUsageBindings{}, err
	}
	manifestDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return intGenISISUsageBindings{}, fmt.Errorf("digest holder profile manifest: %w", err)
	}
	return intGenISISUsageBindings{
		public:                ctx.Public,
		manifestDigest:        manifestDigest,
		publicBinding:         hex.EncodeToString(publicBinding),
		verifierKeyBinding:    hex.EncodeToString(keyBinding),
		credentialFingerprint: fingerprint,
		bindingWidth:          width,
	}, nil
}

func deriveIntGenISISVerifierBindings(ctx IntGenISISPresentationCodecParameters) (intGenISISUsageBindings, error) {
	profile, _, width, err := validateIntGenISISPresentationCodecParameters(ctx)
	if err != nil {
		return intGenISISUsageBindings{}, err
	}
	publicBinding, keyBinding, err := intGenISISStateBindings(ctx.Public, ctx.VerifierKey, width)
	if err != nil {
		return intGenISISUsageBindings{}, err
	}
	manifestDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return intGenISISUsageBindings{}, fmt.Errorf("digest verifier profile manifest: %w", err)
	}
	return intGenISISUsageBindings{
		public:             ctx.Public,
		manifestDigest:     manifestDigest,
		publicBinding:      hex.EncodeToString(publicBinding),
		verifierKeyBinding: hex.EncodeToString(keyBinding),
		bindingWidth:       width,
	}, nil
}

func validateConfiguredDigestHex(name, value string, width int) error {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != width || hex.EncodeToString(decoded) != value {
		return fmt.Errorf("%s must be canonical lowercase %d-byte hex", name, width)
	}
	return nil
}

func newIntGenISISHolderUsageState(bindings intGenISISUsageBindings) holderUsageState {
	return holderUsageState{
		Schema:                protocolid.HolderNonceUsageSchema,
		Kind:                  holderUsageKind,
		ProfileID:             bindings.public.ProfileID,
		ManifestDigest:        bindings.manifestDigest,
		PublicBinding:         bindings.publicBinding,
		VerifierKeyBinding:    bindings.verifierKeyBinding,
		CredentialFingerprint: bindings.credentialFingerprint,
		UsedNonceMask:         0,
	}
}

func (st *holderUsageState) validateAgainst(bindings intGenISISUsageBindings) error {
	if st.Schema != protocolid.HolderNonceUsageSchema {
		return artifactSchemaError("IntGenISIS holder-nonce-usage-state", st.Schema, protocolid.HolderNonceUsageSchema)
	}
	if st.Kind != holderUsageKind || st.ProfileID != bindings.public.ProfileID {
		return fmt.Errorf("holder usage state identity mismatch")
	}
	if err := validateDigestHex("holder manifest digest", st.ManifestDigest); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"holder public binding":         st.PublicBinding,
		"holder verifier-key binding":   st.VerifierKeyBinding,
		"holder credential fingerprint": st.CredentialFingerprint,
	} {
		if err := validateConfiguredDigestHex(name, value, bindings.bindingWidth); err != nil {
			return err
		}
	}
	if st.ManifestDigest != bindings.manifestDigest ||
		st.PublicBinding != bindings.publicBinding ||
		st.VerifierKeyBinding != bindings.verifierKeyBinding ||
		st.CredentialFingerprint != bindings.credentialFingerprint {
		return fmt.Errorf("holder usage state credential binding mismatch")
	}
	return nil
}

func loadIntGenISISHolderUsageState(path string, bindings intGenISISUsageBindings) (holderUsageState, error) {
	var st holderUsageState
	data, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return st, fmt.Errorf("read IntGenISIS holder usage state: %w", err)
	}
	if err := decodeStrictArtifactJSON(data, &st, "IntGenISIS holder-nonce-usage-state", protocolid.HolderNonceUsageSchema); err != nil {
		return st, fmt.Errorf("decode IntGenISIS holder usage state: %w", err)
	}
	if err := st.validateAgainst(bindings); err != nil {
		return st, err
	}
	return st, nil
}

func saveIntGenISISHolderUsageState(path string, st holderUsageState, bindings intGenISISUsageBindings) error {
	if err := st.validateAgainst(bindings); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal IntGenISIS holder usage state: %w", err)
	}
	return replaceCredentialLedger(path, append(encoded, '\n'))
}

func canonicalUsageIdentifier(purpose protocolid.Purpose, values []int64, modulus uint64, bindings intGenISISUsageBindings, extra []byte) (string, error) {
	packed, err := packCanonicalFq20(values, modulus)
	if err != nil {
		return "", err
	}
	manifestDigest, err := hex.DecodeString(bindings.manifestDigest)
	if err != nil {
		return "", fmt.Errorf("decode profile manifest digest: %w", err)
	}
	publicBinding, _ := hex.DecodeString(bindings.publicBinding)
	keyBinding, _ := hex.DecodeString(bindings.verifierKeyBinding)
	payload := make([]byte, 0, len(manifestDigest)+len(publicBinding)+len(keyBinding)+len(extra)+8+len(packed))
	for _, framed := range [][]byte{manifestDigest, publicBinding, keyBinding, extra, packed} {
		var size [8]byte
		binary.LittleEndian.PutUint64(size[:], uint64(len(framed)))
		payload = append(payload, size[:]...)
		payload = append(payload, framed...)
	}
	domain, err := credentialArtifactDomain(bindings.public, purpose)
	if err != nil {
		return "", err
	}
	digest, err := shakeConfiguredBinding(domain, payload, bindings.bindingWidth)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest), nil
}

// reserveIntGenISISNonce burns and durably persists one credential-local nonce
// before proving.
func reserveIntGenISISNonce(path string, credential IntGenISISState, ctx IntGenISISStateCodecContext, nonce uint8) error {
	bindings, err := deriveIntGenISISUsageBindings(credential, ctx)
	if err != nil {
		return err
	}
	if uint32(nonce) >= IntGenISISNonceSpaceSize {
		return fmt.Errorf("nonce=%d outside [0,%d)", nonce, IntGenISISNonceSpaceSize)
	}
	return withExclusiveFileLock(path, func() error {
		st := newIntGenISISHolderUsageState(bindings)
		loaded, loadErr := loadIntGenISISHolderUsageState(path, bindings)
		if loadErr == nil {
			st = loaded
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		bit := uint16(1) << nonce
		if st.UsedNonceMask&bit != 0 {
			return fmt.Errorf("nonce %d was already reserved for this credential", nonce)
		}
		st.UsedNonceMask |= bit
		return saveIntGenISISHolderUsageState(path, st, bindings)
	})
}

func newIntGenISISVerifierState(bindings intGenISISUsageBindings) verifierUsageState {
	return verifierUsageState{
		Schema:             protocolid.VerifierTagUsageSchema,
		Kind:               verifierUsageKind,
		ProfileID:          bindings.public.ProfileID,
		ManifestDigest:     bindings.manifestDigest,
		PublicBinding:      bindings.publicBinding,
		VerifierKeyBinding: bindings.verifierKeyBinding,
		AcceptedTags:       make(map[string]bool),
	}
}

func (st *verifierUsageState) validateAgainst(bindings intGenISISUsageBindings) error {
	if st.Schema != protocolid.VerifierTagUsageSchema {
		return artifactSchemaError("IntGenISIS verifier-tag-state", st.Schema, protocolid.VerifierTagUsageSchema)
	}
	if st.Kind != verifierUsageKind || st.ProfileID != bindings.public.ProfileID {
		return fmt.Errorf("verifier state identity mismatch")
	}
	if err := validateDigestHex("verifier manifest digest", st.ManifestDigest); err != nil {
		return err
	}
	if err := validateConfiguredDigestHex("verifier public binding", st.PublicBinding, bindings.bindingWidth); err != nil {
		return err
	}
	if err := validateConfiguredDigestHex("verifier verifier-key binding", st.VerifierKeyBinding, bindings.bindingWidth); err != nil {
		return err
	}
	if st.ManifestDigest != bindings.manifestDigest || st.PublicBinding != bindings.publicBinding || st.VerifierKeyBinding != bindings.verifierKeyBinding {
		return fmt.Errorf("verifier state public/verifier-key binding mismatch")
	}
	if st.AcceptedTags == nil {
		return fmt.Errorf("verifier state missing accepted-tag set")
	}
	for tag, accepted := range st.AcceptedTags {
		if err := validateConfiguredDigestHex("verifier tag identifier", tag, bindings.bindingWidth); err != nil {
			return err
		}
		if !accepted {
			return fmt.Errorf("verifier state tag identifier %q has false membership", tag)
		}
	}
	return nil
}

func loadIntGenISISVerifierState(path string, bindings intGenISISUsageBindings) (verifierUsageState, error) {
	var st verifierUsageState
	data, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return st, fmt.Errorf("read IntGenISIS verifier state: %w", err)
	}
	if err := decodeStrictArtifactJSON(data, &st, "IntGenISIS verifier-tag-state", protocolid.VerifierTagUsageSchema); err != nil {
		return st, fmt.Errorf("decode IntGenISIS verifier state: %w", err)
	}
	if err := st.validateAgainst(bindings); err != nil {
		return st, err
	}
	return st, nil
}

func saveIntGenISISVerifierState(path string, st verifierUsageState, bindings intGenISISUsageBindings) error {
	if err := st.validateAgainst(bindings); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal IntGenISIS verifier state: %w", err)
	}
	return replaceCredentialLedger(path, append(encoded, '\n'))
}

// checkAndMarkIntGenISISPresentation atomically inserts the tag into the bound
// accepted-tag set. Callers must cryptographically verify the canonical proof
// with the same parameters before invoking this transition.
func checkAndMarkIntGenISISPresentation(path string, pres IntGenISISPresentation, params IntGenISISPresentationCodecParameters) error {
	if _, err := MarshalIntGenISISPresentation(pres, params); err != nil {
		return fmt.Errorf("validate presentation before replay transition: %w", err)
	}
	bindings, err := deriveIntGenISISVerifierBindings(params)
	if err != nil {
		return err
	}
	tagID, err := canonicalUsageIdentifier(protocolid.PurposeTag, pres.Tag, params.Public.Modulus, bindings, []byte(verifierUsageKind))
	if err != nil {
		return fmt.Errorf("derive verifier tag identifier: %w", err)
	}
	return withExclusiveFileLock(path, func() error {
		st := newIntGenISISVerifierState(bindings)
		loaded, loadErr := loadIntGenISISVerifierState(path, bindings)
		if loadErr == nil {
			st = loaded
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		if st.AcceptedTags[tagID] {
			return fmt.Errorf("replayed IntGenISIS tag")
		}
		st.AcceptedTags[tagID] = true
		return saveIntGenISISVerifierState(path, st, bindings)
	})
}
