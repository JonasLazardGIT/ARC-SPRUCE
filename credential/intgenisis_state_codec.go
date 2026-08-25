package credential

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

var intGenISISStateMagic = [8]byte{'S', 'P', 'R', 'S', 'T', 'A', 'T', '2'}

// IntGenISISStateCodecContext supplies all public and reconstructible state.
// PublicParamsPath is routing metadata only; its contents are represented by
// Public and are cryptographically bound at the configured transcript width.
type IntGenISISStateCodecContext struct {
	Public           PublicParams
	VerifierKey      IntGenISISVerifierKey
	PublicParamsPath string
}

// marshalIntGenISISState returns the canonical compact binary encoding.
// MAttr, K, paths, public NTRU data, and every profile/layout field are
// reconstructed from the trusted context.
func marshalIntGenISISState(st IntGenISISState, ctx IntGenISISStateCodecContext) ([]byte, error) {
	manifest, profile, bindingWidth, err := validateIntGenISISStateContext(ctx)
	if err != nil {
		return nil, err
	}
	if err := st.ValidateAgainst(ctx.Public, ctx.VerifierKey); err != nil {
		return nil, fmt.Errorf("validate credential-state source: %w", err)
	}
	if st.CredentialPublicPath != ctx.PublicParamsPath {
		return nil, fmt.Errorf("state credential_public_path=%q does not match codec context path %q", st.CredentialPublicPath, ctx.PublicParamsPath)
	}
	if st.PackedNCols != manifest.Showing.NCols {
		return nil, fmt.Errorf("state packed_ncols=%d want trusted showing width %d", st.PackedNCols, manifest.Showing.NCols)
	}

	publicBinding, keyBinding, err := intGenISISStateBindings(ctx.Public, ctx.VerifierKey, bindingWidth)
	if err != nil {
		return nil, err
	}
	message := make([]int64, 0, profile.N*profile.EllM)
	for _, row := range st.M {
		message = append(message, row...)
	}
	packedMessage, err := packCanonicalTernary243(message)
	if err != nil {
		return nil, fmt.Errorf("pack credential-state all-ternary message: %w", err)
	}

	ternaryRows := make([]int64, 0, stateTernaryValueCount(profile))
	for _, rows := range [][][]int64{st.S, st.E, st.MuSig, st.X0, st.X1} {
		for _, row := range rows {
			ternaryRows = append(ternaryRows, row...)
		}
	}
	packedTernaryRows, err := packCanonicalTernary243(ternaryRows)
	if err != nil {
		return nil, fmt.Errorf("pack credential-state ternary witnesses: %w", err)
	}

	signature := make([]int64, 0, len(st.SigS1)+len(st.SigS2))
	signature = append(signature, st.SigS1...)
	signature = append(signature, st.SigS2...)
	packedSignature, err := packCanonicalShiftedSignature(signature, ctx.VerifierKey.SignatureBound)
	if err != nil {
		return nil, fmt.Errorf("pack credential-state signature: %w", err)
	}

	wantLen, err := intGenISISStateEncodedLen(profile, ctx.VerifierKey.SignatureBound, bindingWidth)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, wantLen)
	out = append(out, intGenISISStateMagic[:]...)
	out = append(out, publicBinding...)
	out = append(out, keyBinding...)
	out = append(out, packedMessage...)
	out = append(out, packedTernaryRows...)
	out = append(out, packedSignature...)
	if len(out) != wantLen {
		return nil, fmt.Errorf("internal credential-state length=%d want %d", len(out), wantLen)
	}
	return out, nil
}

// unmarshalIntGenISISState decodes only the retained canonical form.
func unmarshalIntGenISISState(data []byte, ctx IntGenISISStateCodecContext) (IntGenISISState, error) {
	var zero IntGenISISState
	manifest, profile, bindingWidth, err := validateIntGenISISStateContext(ctx)
	if err != nil {
		return zero, err
	}
	wantLen, err := intGenISISStateEncodedLen(profile, ctx.VerifierKey.SignatureBound, bindingWidth)
	if err != nil {
		return zero, err
	}
	if len(data) != wantLen {
		return zero, fmt.Errorf("credential-state length=%d want exactly %d", len(data), wantLen)
	}
	off := 0
	if !bytes.Equal(data[:len(intGenISISStateMagic)], intGenISISStateMagic[:]) {
		return zero, fmt.Errorf("invalid IntGenISIS credential-state magic")
	}
	off += len(intGenISISStateMagic)
	publicBinding, keyBinding, err := intGenISISStateBindings(ctx.Public, ctx.VerifierKey, bindingWidth)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(data[off:off+bindingWidth], publicBinding) {
		return zero, fmt.Errorf("credential-state public-parameter binding mismatch")
	}
	off += bindingWidth
	if !bytes.Equal(data[off:off+bindingWidth], keyBinding) {
		return zero, fmt.Errorf("credential-state verifier-key binding mismatch")
	}
	off += bindingWidth

	layout, err := DefaultSemanticMessageLayout(profile, IntGenISISPRFPoseidonKeyLen)
	if err != nil {
		return zero, fmt.Errorf("derive credential-state semantic layout: %w", err)
	}
	messageCount := profile.N * profile.EllM
	messageBytes := packedTernary243Len(messageCount)
	message, err := unpackCanonicalTernary243(data[off:off+messageBytes], messageCount)
	if err != nil {
		return zero, fmt.Errorf("decode credential-state all-ternary message: %w", err)
	}
	off += messageBytes
	messageRows := zeroRows(profile.EllM, profile.N)
	messageOff := 0
	for i := range messageRows {
		copy(messageRows[i], message[messageOff:messageOff+profile.N])
		messageOff += profile.N
	}
	semantic, err := decodeSemanticMessage(layout, messageRows)
	if err != nil {
		return zero, fmt.Errorf("reconstruct credential-state semantic message: %w", err)
	}

	ternaryCount := stateTernaryValueCount(profile)
	ternaryBytes := packedTernary243Len(ternaryCount)
	ternaryValues, err := unpackCanonicalTernary243(data[off:off+ternaryBytes], ternaryCount)
	if err != nil {
		return zero, fmt.Errorf("decode credential-state ternary witnesses: %w", err)
	}
	off += ternaryBytes
	valueOff := 0
	takeRows := func(count int) [][]int64 {
		rows := zeroRows(count, profile.N)
		for i := range rows {
			copy(rows[i], ternaryValues[valueOff:valueOff+profile.N])
			valueOff += profile.N
		}
		return rows
	}
	sRows := takeRows(profile.KS)
	eRows := takeRows(profile.NC)
	muSigRows := takeRows(profile.EllMuSig)
	x0Rows := takeRows(profile.EllX0)
	x1Rows := takeRows(profile.EllX1)
	if valueOff != len(ternaryValues) {
		return zero, fmt.Errorf("internal credential-state ternary geometry consumed %d of %d values", valueOff, len(ternaryValues))
	}

	signatureCount := 2 * profile.N
	signature, err := unpackCanonicalShiftedSignature(data[off:], signatureCount, ctx.VerifierKey.SignatureBound)
	if err != nil {
		return zero, fmt.Errorf("decode credential-state signature: %w", err)
	}
	off = len(data)
	if off != wantLen {
		return zero, fmt.Errorf("internal credential-state decoder stopped at %d of %d bytes", off, wantLen)
	}

	st := IntGenISISState{
		Schema:               protocolid.CredentialStateSchema,
		ProfileID:            ctx.Public.ProfileID,
		PrimitiveProfileID:   ctx.Public.PrimitiveProfileID,
		PRFProfile:           ctx.Public.PRFProfile,
		TranscriptMode:       ctx.Public.TranscriptMode,
		ManifestDigest:       ctx.Public.ManifestDigest,
		RelationID:           ctx.Public.RelationID,
		LayoutID:             ctx.Public.LayoutID,
		M:                    semantic.M,
		MAttr:                semantic.MAttr,
		K:                    semantic.K,
		S:                    sRows,
		E:                    eRows,
		MuSig:                muSigRows,
		X0:                   x0Rows,
		X1:                   x1Rows,
		SigS1:                append([]int64(nil), signature[:profile.N]...),
		SigS2:                append([]int64(nil), signature[profile.N:]...),
		RingDegree:           profile.N,
		PackedNCols:          manifest.Showing.NCols,
		CredentialPublicPath: ctx.PublicParamsPath,
		HashRelation:         ctx.Public.HashRelation,
		BPath:                ctx.Public.BPath,
		PRFParamsPath:        manifest.PRFParamsPath,
		NTRUPublic:           cloneInt64Rows(ctx.VerifierKey.NTRUPublic),
		SignatureBound:       ctx.VerifierKey.SignatureBound,
	}
	if err := st.ValidateAgainst(ctx.Public, ctx.VerifierKey); err != nil {
		return zero, fmt.Errorf("validate decoded credential-state: %w", err)
	}
	return st, nil
}

// SaveIntGenISISState atomically writes a mode-0600 canonical state.
func SaveIntGenISISState(path string, st IntGenISISState, ctx IntGenISISStateCodecContext) error {
	data, err := marshalIntGenISISState(st, ctx)
	if err != nil {
		return err
	}
	if err := createCredentialFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write IntGenISIS credential-state: %w", err)
	}
	return nil
}

// LoadIntGenISISState reads exactly the context-derived fixed state length,
// bounding allocation before parsing.
func LoadIntGenISISState(path string, ctx IntGenISISStateCodecContext) (IntGenISISState, error) {
	var zero IntGenISISState
	_, profile, bindingWidth, err := validateIntGenISISStateContext(ctx)
	if err != nil {
		return zero, err
	}
	wantLen, err := intGenISISStateEncodedLen(profile, ctx.VerifierKey.SignatureBound, bindingWidth)
	if err != nil {
		return zero, err
	}
	data, err := readExactBoundedFile(path, wantLen)
	if err != nil {
		return zero, fmt.Errorf("read IntGenISIS credential-state: %w", err)
	}
	st, err := unmarshalIntGenISISState(data, ctx)
	if err != nil {
		return zero, fmt.Errorf("decode IntGenISIS credential-state %s: %w", path, err)
	}
	return st, nil
}

// intGenISISStateFingerprint validates canonical bytes and returns a
// configured-width SHAKE-256 fingerprint.  The fingerprint is an identifier,
// not a MAC or an authenticity claim.
func intGenISISStateFingerprint(data []byte, ctx IntGenISISStateCodecContext) (string, error) {
	_, _, bindingWidth, err := validateIntGenISISStateContext(ctx)
	if err != nil {
		return "", err
	}
	if _, err := unmarshalIntGenISISState(data, ctx); err != nil {
		return "", err
	}
	publicBinding, keyBinding, err := intGenISISStateBindings(ctx.Public, ctx.VerifierKey, bindingWidth)
	if err != nil {
		return "", err
	}
	payload := make([]byte, 0, len(publicBinding)+len(keyBinding)+len(data))
	payload = append(payload, publicBinding...)
	payload = append(payload, keyBinding...)
	payload = append(payload, data...)
	domain, err := credentialArtifactDomain(ctx.Public, protocolid.PurposeFingerprint)
	if err != nil {
		return "", err
	}
	fingerprint, err := shakeConfiguredBinding(domain, payload, bindingWidth)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(fingerprint), nil
}

func validateIntGenISISStateContext(ctx IntGenISISStateCodecContext) (Profile, IntGenISISProfile, int, error) {
	manifest, profile, bindingWidth, err := validateIntGenISISPublicKeyContext(ctx.Public, ctx.VerifierKey)
	if err != nil {
		return Profile{}, IntGenISISProfile{}, 0, err
	}
	if strings.TrimSpace(ctx.PublicParamsPath) == "" {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("credential-state codec context requires public-parameter path")
	}
	return manifest, profile, bindingWidth, nil
}

func validateIntGenISISPublicKeyContext(public PublicParams, key IntGenISISVerifierKey) (Profile, IntGenISISProfile, int, error) {
	if err := key.ValidateAgainst(public); err != nil {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("validate retained public/key context: %w", err)
	}
	manifest, ok := LookupProfile(public.ProfileID)
	if !ok {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("unknown profile_id %q", public.ProfileID)
	}
	profile, ok := LookupIntGenISISProfile(public.PrimitiveProfileID)
	if !ok {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("unknown primitive profile %q", public.PrimitiveProfileID)
	}
	if err := ValidateProfile(manifest); err != nil || public.PrimitiveProfileID != IntGenISISPrimitiveTernary1024 || profile.N != 1024 ||
		manifest.ClaimScope != ClaimProofOnly || manifest.RelationID != IntGenISISRelationID || manifest.LayoutID != IntGenISISLayoutID ||
		manifest.Issuance.TranscriptOmissionMode != IntGenISISTranscriptOmissionMode || manifest.Showing.TranscriptOmissionMode != IntGenISISTranscriptOmissionMode {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("canonical codec is unavailable for profile %q", public.ProfileID)
	}
	bits := manifest.Issuance.FSOutputBits
	if manifest.Showing.FSOutputBits > bits {
		bits = manifest.Showing.FSOutputBits
	}
	if bits < 128 || bits > 512 || bits%8 != 0 {
		return Profile{}, IntGenISISProfile{}, 0, fmt.Errorf("invalid configured binding width %d bits", bits)
	}
	return manifest, profile, (bits + 7) / 8, nil
}

func intGenISISStateBindings(public PublicParams, key IntGenISISVerifierKey, width int) ([]byte, []byte, error) {
	publicBytes, err := canonicalPublicParamsBytes(public)
	if err != nil {
		return nil, nil, fmt.Errorf("canonicalize public parameters for credential-state binding: %w", err)
	}
	keyBytes, err := json.Marshal(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal verifier key for credential-state binding: %w", err)
	}
	publicDomain, err := credentialArtifactDomain(public, protocolid.PurposePublicBinding)
	if err != nil {
		return nil, nil, err
	}
	publicBinding, err := shakeConfiguredBinding(publicDomain, publicBytes, width)
	if err != nil {
		return nil, nil, err
	}
	keyDomain, err := credentialArtifactDomain(public, protocolid.PurposeKeyBinding)
	if err != nil {
		return nil, nil, err
	}
	keyBinding, err := shakeConfiguredBinding(keyDomain, keyBytes, width)
	if err != nil {
		return nil, nil, err
	}
	return publicBinding, keyBinding, nil
}

func credentialArtifactDomain(public PublicParams, purpose protocolid.Purpose) ([]byte, error) {
	return protocolid.Frame(protocolid.ComponentCredential, purpose, protocolid.Binding{
		ProfileID: string(public.ProfileID), ManifestDigest: public.ManifestDigest,
		Phase: protocolid.PhaseShowing, Relation: public.RelationID, Layout: public.LayoutID,
	})
}

func shakeConfiguredBinding(domain, payload []byte, width int) ([]byte, error) {
	if width <= 0 || width > 64 {
		return nil, fmt.Errorf("configured binding width=%d outside [1,64] bytes", width)
	}
	xof := sha3.NewShake256()
	var frame [8]byte
	binary.LittleEndian.PutUint64(frame[:], uint64(len(domain)))
	_, _ = xof.Write(frame[:])
	_, _ = xof.Write(domain)
	binary.LittleEndian.PutUint64(frame[:], uint64(width))
	_, _ = xof.Write(frame[:])
	binary.LittleEndian.PutUint64(frame[:], uint64(len(payload)))
	_, _ = xof.Write(frame[:])
	_, _ = xof.Write(payload)
	out := make([]byte, width)
	if _, err := io.ReadFull(xof, out); err != nil {
		return nil, fmt.Errorf("expand configured binding: %w", err)
	}
	return out, nil
}

func intGenISISStateEncodedLen(profile IntGenISISProfile, signatureBound int64, bindingWidth int) (int, error) {
	if _, err := DefaultSemanticMessageLayout(profile, IntGenISISPRFPoseidonKeyLen); err != nil {
		return 0, err
	}
	signatureBytes, err := packedShiftedSignatureLen(2*profile.N, signatureBound)
	if err != nil {
		return 0, err
	}
	return len(intGenISISStateMagic) + 2*bindingWidth +
		packedTernary243Len(profile.N*profile.EllM) +
		packedTernary243Len(stateTernaryValueCount(profile)) + signatureBytes, nil
}

func stateTernaryValueCount(profile IntGenISISProfile) int {
	return profile.N * (profile.KS + profile.NC + profile.EllMuSig + profile.EllX0 + profile.EllX1)
}

func packedTernary243Len(count int) int {
	return (count + 4) / 5
}

func packCanonicalTernary243(values []int64) ([]byte, error) {
	out := make([]byte, packedTernary243Len(len(values)))
	for group := range out {
		acc := 0
		pow := 1
		for lane := 0; lane < 5; lane++ {
			idx := group*5 + lane
			if idx >= len(values) {
				break
			}
			v := values[idx]
			if v < -1 || v > 1 {
				return nil, fmt.Errorf("ternary value[%d]=%d outside {-1,0,1}", idx, v)
			}
			acc += int(v+1) * pow
			pow *= 3
		}
		out[group] = byte(acc)
	}
	return out, nil
}

func unpackCanonicalTernary243(data []byte, count int) ([]int64, error) {
	if count < 0 || len(data) != packedTernary243Len(count) {
		return nil, fmt.Errorf("ternary base-243 length=%d want %d", len(data), packedTernary243Len(count))
	}
	out := make([]int64, count)
	for group, encoded := range data {
		acc := int(encoded)
		if acc >= 243 {
			return nil, fmt.Errorf("ternary group %d=%d is not canonical base-243", group, encoded)
		}
		lanes := 5
		if remain := count - group*5; remain < lanes {
			lanes = remain
		}
		for lane := 0; lane < lanes; lane++ {
			out[group*5+lane] = int64(acc%3) - 1
			acc /= 3
		}
		if acc != 0 {
			return nil, fmt.Errorf("ternary group %d has nonzero spare digits", group)
		}
	}
	return out, nil
}

func shiftedSignatureBitWidth(bound int64) (int, error) {
	if bound <= 0 || bound > (1<<30) {
		return 0, fmt.Errorf("signature bound=%d outside supported range", bound)
	}
	max := uint64(2 * bound)
	width := 0
	for max > 0 {
		width++
		max >>= 1
	}
	if width == 0 || 4*width > 64 {
		return 0, fmt.Errorf("unsupported signature bit width %d", width)
	}
	return width, nil
}

func packedShiftedSignatureLen(count int, bound int64) (int, error) {
	if count < 0 {
		return 0, fmt.Errorf("negative signature coefficient count")
	}
	width, err := shiftedSignatureBitWidth(bound)
	if err != nil {
		return 0, err
	}
	groupBytes := (4*width + 7) / 8
	return ((count + 3) / 4) * groupBytes, nil
}

func packCanonicalShiftedSignature(values []int64, bound int64) ([]byte, error) {
	width, err := shiftedSignatureBitWidth(bound)
	if err != nil {
		return nil, err
	}
	groupBytes := (4*width + 7) / 8
	out := make([]byte, ((len(values)+3)/4)*groupBytes)
	mask := uint64(1<<width) - 1
	for group := 0; group < (len(values)+3)/4; group++ {
		var acc uint64
		for lane := 0; lane < 4; lane++ {
			idx := 4*group + lane
			if idx >= len(values) {
				break
			}
			v := values[idx]
			if v < -bound || v > bound {
				return nil, fmt.Errorf("signature coefficient[%d]=%d outside [-%d,%d]", idx, v, bound, bound)
			}
			shifted := uint64(v + bound)
			if shifted > mask {
				return nil, fmt.Errorf("signature coefficient[%d] does not fit %d bits", idx, width)
			}
			acc |= shifted << (lane * width)
		}
		for i := 0; i < groupBytes; i++ {
			out[group*groupBytes+i] = byte(acc >> (8 * i))
		}
	}
	return out, nil
}

func unpackCanonicalShiftedSignature(data []byte, count int, bound int64) ([]int64, error) {
	width, err := shiftedSignatureBitWidth(bound)
	if err != nil {
		return nil, err
	}
	wantLen, err := packedShiftedSignatureLen(count, bound)
	if err != nil {
		return nil, err
	}
	if len(data) != wantLen {
		return nil, fmt.Errorf("packed signature length=%d want %d", len(data), wantLen)
	}
	groupBytes := (4*width + 7) / 8
	mask := uint64(1<<width) - 1
	usedBits := 4 * width
	out := make([]int64, count)
	for group := 0; group < (count+3)/4; group++ {
		var acc uint64
		for i := 0; i < groupBytes; i++ {
			acc |= uint64(data[group*groupBytes+i]) << (8 * i)
		}
		if usedBits%8 != 0 && acc>>usedBits != 0 {
			return nil, fmt.Errorf("signature group %d has nonzero spare bits", group)
		}
		lanes := 4
		if remain := count - 4*group; remain < lanes {
			lanes = remain
		}
		for lane := 0; lane < lanes; lane++ {
			shifted := (acc >> (lane * width)) & mask
			if shifted > uint64(2*bound) {
				return nil, fmt.Errorf("signature group %d lane %d encodes %d above 2*bound=%d", group, lane, shifted, 2*bound)
			}
			out[4*group+lane] = int64(shifted) - bound
		}
		if lanes < 4 && acc>>(lanes*width) != 0 {
			return nil, fmt.Errorf("signature group %d has nonzero spare lanes", group)
		}
	}
	return out, nil
}

func readExactBoundedFile(path string, wantLen int) ([]byte, error) {
	if wantLen <= 0 {
		return nil, fmt.Errorf("invalid expected file length %d", wantLen)
	}
	data, err := artifactio.ReadRegularFile(path, int64(wantLen))
	if err != nil {
		return nil, err
	}
	if len(data) != wantLen {
		return nil, fmt.Errorf("file length=%d want exactly %d", len(data), wantLen)
	}
	return data, nil
}
