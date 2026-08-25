package credential

import (
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

const (
	IntGenISISRelationID             = protocolid.RelationIntGenISIS
	IntGenISISLayoutID               = protocolid.LayoutIntGenISISSemanticMessage
	IntGenISISTranscriptProtocol     = "smallfield-2025-1085-salted-tapes"
	IntGenISISTranscriptSuite        = "smallwood-2025-1085-salted-decs"
	IntGenISISTranscriptOmissionMode = "canonical-reconstruction"
	IntGenISISSecurityGate           = "smallwood-2025-1085-eq3-ell-prime"
	IntGenISISReplayProjection       = "project-u-digits-y-bounded-sources"

	IntGenISISRateLimitMode             = "hidden-nonce-public-tag"
	IntGenISISHolderUsageMode           = "explicit-nonce-burn-set"
	IntGenISISVerifierStateMode         = "atomic-accepted-tag-set"
	IntGenISISFixedZeroLaneCount        = 11
	IntGenISISNonceLaneCount            = 1
	IntGenISISNonceSpaceSize     uint32 = 16
	IntGenISISNonceBits          uint32 = 4
)

const (
	IntGenISISProofCodec        = "canonical-radix-q"
	IntGenISISStateCodec        = "compact-all-ternary-state"
	IntGenISISPresentationCodec = "compact-tag-proof-presentation"
)

// CodecPolicy binds the canonical encodings whose fixed-width identities are
// carried by proofs and persisted credential artifacts.
type CodecPolicy struct {
	Proof              string `json:"proof"`
	CredentialState    string `json:"credential_state"`
	Presentation       string `json:"presentation"`
	MinimalEncoding    bool   `json:"minimal_encoding"`
	RejectTrailingData bool   `json:"reject_trailing_data"`
}

func intGenISISCodecPolicy() CodecPolicy {
	return CodecPolicy{
		Proof: IntGenISISProofCodec, CredentialState: IntGenISISStateCodec,
		Presentation: IntGenISISPresentationCodec, MinimalEncoding: true,
		RejectTrailingData: true,
	}
}

func (p CodecPolicy) validate() error {
	if p != intGenISISCodecPolicy() {
		return fmt.Errorf("unsupported IntGenISIS codec policy %+v", p)
	}
	return nil
}

// RateLimitPolicy is an immutable part of every profile manifest and public
// parameter identity.
type RateLimitPolicy struct {
	Mode              string `json:"mode"`
	FixedZeroLanes    uint32 `json:"fixed_zero_lanes"`
	NonceLanes        uint32 `json:"nonce_lanes"`
	NonceSpaceSize    uint32 `json:"nonce_space_size"`
	NonceBits         uint32 `json:"nonce_bits"`
	HolderUsageMode   string `json:"holder_usage_mode"`
	VerifierStateMode string `json:"verifier_state_mode"`
}

func intGenISISRateLimitPolicy() RateLimitPolicy {
	return RateLimitPolicy{
		Mode: IntGenISISRateLimitMode, FixedZeroLanes: IntGenISISFixedZeroLaneCount,
		NonceLanes: IntGenISISNonceLaneCount, NonceSpaceSize: IntGenISISNonceSpaceSize,
		NonceBits: IntGenISISNonceBits, HolderUsageMode: IntGenISISHolderUsageMode,
		VerifierStateMode: IntGenISISVerifierStateMode,
	}
}

func (p RateLimitPolicy) validate() error {
	if p != intGenISISRateLimitPolicy() {
		return fmt.Errorf("unsupported IntGenISIS rate-limit policy %+v", p)
	}
	return nil
}

// ResolveIntGenISISTranscript accepts the sole retained semantic identity.
func ResolveIntGenISISTranscript(mode string) (protocol, suite string, err error) {
	if mode != IntGenISISTranscriptProtocol {
		return "", "", fmt.Errorf("unsupported IntGenISIS transcript mode %q", mode)
	}
	return IntGenISISTranscriptProtocol, IntGenISISTranscriptSuite, nil
}

func ResolveIntGenISISTranscriptOmission(mode string) (string, error) {
	if mode != IntGenISISTranscriptOmissionMode {
		return "", fmt.Errorf("unsupported IntGenISIS transcript omission mode %q", mode)
	}
	return mode, nil
}
