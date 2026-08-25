// Package protocolid defines the single public SPRUCE protocol identity.
//
// The package deliberately contains no alternate identity registry. Every
// manifest, transcript, and persisted artifact uses one semantic identity.
package protocolid

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// Artifact schema identifiers are fixed parts of persisted protocol formats.
const (
	ManifestSchema         = "spruce.profile-manifest"
	PublicParametersSchema = "spruce.public-parameters"
	VerifierKeySchema      = "spruce.verifier-key"
	CredentialStateSchema  = "spruce.credential-state.all-ternary"
	HolderNonceUsageSchema = "spruce.holder-nonce-usage"
	VerifierTagUsageSchema = "spruce.verifier-tag-usage"
	IssuanceSchema         = "spruce.issuance.all-ternary"
	NTRUParametersSchema   = "spruce.ntru-parameters"
	NTRUKeySchema          = "spruce.ntru-key"
	NTRUSignatureSchema    = "spruce.ntru-signature"
)

// CanonicalLabel identifies byte strings whose existing value is part of a
// frozen profile manifest. Keeping these labels typed prevents call sites from
// inventing hash prefixes while preserving the reviewed manifest digests.
type CanonicalLabel string

// Canonical manifest labels are frozen profile-identity inputs.
const (
	CanonicalLabelPRFParameters CanonicalLabel = "spruce/prf/parameters"
	CanonicalLabelFieldProfile  CanonicalLabel = "spruce/field-profile"
)

// SemanticKind identifies closed nested encodings, non-transcript hashes, and
// in-process cache keys. A nested transcript payload uses this semantic frame
// inside an outer, fully profile-bound Frame; callers never supply a domain
// string.
type SemanticKind string

// Semantic encodings are closed, domain-separated payload kinds.
const (
	SemanticPublicParameters    SemanticKind = "public-parameters"
	SemanticBMatrix             SemanticKind = "b-matrix"
	SemanticVerifierKey         SemanticKind = "verifier-key"
	SemanticNTRUParameters      SemanticKind = "ntru-parameters"
	SemanticNTRUPublicKey       SemanticKind = "ntru-public-key"
	SemanticNTRUSignatureBundle SemanticKind = "ntru-signature-bundle"
	SemanticPRFInputTraceCache  SemanticKind = "prf-input-trace-cache"
	SemanticPRFInputOmega       SemanticKind = "prf-input-omega"
	SemanticShowingLinearMap    SemanticKind = "showing-linear-map"
	SemanticTransformBridge     SemanticKind = "transform-bridge"
	SemanticPublicStatement     SemanticKind = "public-statement"
	SemanticRelationLayout      SemanticKind = "relation-layout"
	SemanticPublicLayout        SemanticKind = "public-layout-statement"
	SemanticProofCodec          SemanticKind = "proof-codec"
	SemanticQKernel             SemanticKind = "q-kernel"
	SemanticSmallFieldMatrix    SemanticKind = "small-field-matrix"
	SemanticSmallFieldPayload   SemanticKind = "small-field-payload"
	SemanticSmallFieldOmission  SemanticKind = "small-field-omission"
	SemanticSmallFieldProof     SemanticKind = "small-field-proof"
	SemanticInterpolationPlan   SemanticKind = "interpolation-plan"
	SemanticSourceTree          SemanticKind = "source-tree"
)

// Component selects one protocol subsystem. Values are closed so transcript
// call sites cannot invent ad-hoc domains.
type Component string

// Protocol components are closed transcript-domain selectors.
const (
	ComponentFiatShamir Component = "fiat-shamir"
	ComponentDECS       Component = "decs"
	ComponentMerkle     Component = "merkle"
	ComponentEvaluation Component = "evaluation"
	ComponentCredential Component = "credential"
)

// Purpose identifies the semantic operation within a component.
type Purpose string

// Protocol purposes identify operations within a transcript component.
const (
	PurposeInitialize             Purpose = "initialize"
	PurposeRound                  Purpose = "round"
	PurposeParallelChallenge      Purpose = "parallel-challenge"
	PurposeAggregateChallenge     Purpose = "aggregate-challenge"
	PurposeEvaluationPoint        Purpose = "evaluation-point"
	PurposeEvaluationCoefficients Purpose = "evaluation-coefficients"
	PurposeTailChallenge          Purpose = "tail-challenge"
	PurposeLeaf                   Purpose = "leaf"
	PurposeNode                   Purpose = "node"
	PurposeGamma                  Purpose = "gamma"
	PurposeTag                    Purpose = "tag"
	PurposePublicBinding          Purpose = "public-binding"
	PurposeKeyBinding             Purpose = "key-binding"
	PurposeFingerprint            Purpose = "fingerprint"
	PurposeParameters             Purpose = "parameters"
	PurposeLayout                 Purpose = "layout"
)

// Phase identifies the complete protocol phase bound by a transcript.
type Phase string

// Protocol phases distinguish issuance from showing transcripts.
const (
	PhaseIssuance Phase = "issuance"
	PhaseShowing  Phase = "showing"
)

const (
	// RelationIntGenISIS is the sole retained proof relation.
	RelationIntGenISIS = "intgenisis-relation-ternary-message-prf-tag"
	// LayoutIntGenISISSemanticMessage identifies the logical committed message.
	// The carrier-aligned coefficient placement is an internal compiler encoding.
	LayoutIntGenISISSemanticMessage = "intgenisis-message-928-payload-96-prf-key"
)

// Binding is the common immutable identity absorbed by protocol domains.
// Round is encoded only when HasRound is true.
type Binding struct {
	ProfileID      string
	ManifestDigest string
	Phase          Phase
	Relation       string
	Layout         string
	Round          uint8
	HasRound       bool
}

// Validate checks the canonical public identity fields.
func (b Binding) Validate() error {
	if b.ProfileID == "" {
		return fmt.Errorf("protocol identity: empty profile ID")
	}
	decoded, err := hex.DecodeString(b.ManifestDigest)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("protocol identity: manifest digest must be 32-byte lowercase hexadecimal")
	}
	if hex.EncodeToString(decoded) != b.ManifestDigest {
		return fmt.Errorf("protocol identity: manifest digest is not canonical lowercase hexadecimal")
	}
	if b.Phase != PhaseIssuance && b.Phase != PhaseShowing {
		return fmt.Errorf("protocol identity: unsupported phase %q", b.Phase)
	}
	if b.Relation != RelationIntGenISIS {
		return fmt.Errorf("protocol identity: unsupported relation %q", b.Relation)
	}
	if b.Layout != LayoutIntGenISISSemanticMessage {
		return fmt.Errorf("protocol identity: unsupported layout %q", b.Layout)
	}
	return nil
}

func validComponent(component Component) bool {
	switch component {
	case ComponentFiatShamir, ComponentDECS, ComponentMerkle,
		ComponentEvaluation, ComponentCredential:
		return true
	default:
		return false
	}
}

func validPurpose(purpose Purpose) bool {
	switch purpose {
	case PurposeInitialize, PurposeRound, PurposeParallelChallenge,
		PurposeAggregateChallenge, PurposeEvaluationPoint,
		PurposeEvaluationCoefficients, PurposeTailChallenge, PurposeLeaf, PurposeNode,
		PurposeGamma, PurposeTag,
		PurposePublicBinding, PurposeKeyBinding, PurposeFingerprint,
		PurposeParameters, PurposeLayout:
		return true
	default:
		return false
	}
}

func validSemanticKind(kind SemanticKind) bool {
	switch kind {
	case SemanticPublicParameters, SemanticBMatrix, SemanticVerifierKey, SemanticNTRUParameters,
		SemanticNTRUPublicKey, SemanticNTRUSignatureBundle,
		SemanticPRFInputTraceCache, SemanticPRFInputOmega, SemanticShowingLinearMap,
		SemanticTransformBridge, SemanticPublicStatement, SemanticRelationLayout,
		SemanticPublicLayout, SemanticProofCodec, SemanticQKernel,
		SemanticSmallFieldMatrix, SemanticSmallFieldPayload,
		SemanticSmallFieldOmission, SemanticSmallFieldProof,
		SemanticInterpolationPlan, SemanticSourceTree:
		return true
	default:
		return false
	}
}

// SemanticFrame returns the canonical prefix for a closed semantic payload.
// Unlike Frame it carries no profile or phase. Standalone identities may be
// built before a profile exists; transcript payloads receive the complete
// profile, phase, relation, layout, round, and purpose binding from their
// enclosing Frame. Callers append payload fields with explicit lengths.
func SemanticFrame(kind SemanticKind) ([]byte, error) {
	if !validSemanticKind(kind) {
		return nil, fmt.Errorf("protocol identity: unsupported semantic kind %q", kind)
	}
	out := make([]byte, 0, 64)
	out = appendField(out, []byte("spruce"))
	out = appendField(out, []byte("semantic"))
	out = appendField(out, []byte(kind))
	return out, nil
}

// Frame returns the canonical length-framed domain prefix for one operation.
func Frame(component Component, purpose Purpose, binding Binding) ([]byte, error) {
	return AppendFrame(nil, component, purpose, binding)
}

// AppendFrame appends one canonical domain prefix to dst. It is equivalent to
// Frame but lets hot hashing paths reuse caller-owned storage.
func AppendFrame(dst []byte, component Component, purpose Purpose, binding Binding) ([]byte, error) {
	if !validComponent(component) {
		return nil, fmt.Errorf("protocol identity: unsupported component %q", component)
	}
	if !validPurpose(purpose) {
		return nil, fmt.Errorf("protocol identity: unsupported purpose %q", purpose)
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	out := dst
	if out == nil {
		out = make([]byte, 0, 192)
	}
	out = appendField(out, []byte("spruce"))
	out = appendField(out, []byte(component))
	out = appendField(out, []byte(purpose))
	out = appendField(out, []byte(binding.ProfileID))
	digest, _ := hex.DecodeString(binding.ManifestDigest)
	out = appendField(out, digest)
	out = appendField(out, []byte(binding.Phase))
	out = appendField(out, []byte(binding.Relation))
	out = appendField(out, []byte(binding.Layout))
	if binding.HasRound {
		out = append(out, 1, binding.Round)
	} else {
		out = append(out, 0)
	}
	return out, nil
}

func appendField(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(value)))
	return append(dst, value...)
}
