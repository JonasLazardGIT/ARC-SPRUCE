package workflow

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/piop"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type intGenISISHolderWitnessSpec struct {
	M     [][]int64 `json:"M"`
	MAttr [][]int64 `json:"m,omitempty"`
	K     [][]int64 `json:"k,omitempty"`
	S     [][]int64 `json:"s"`
	E     [][]int64 `json:"e"`
}

// persistedProofParameters is the exact profile-derived issuance parameter
// binding carried by the existing JSON artifacts. The field tag remains
// "smallwood" because it is part of their canonical encoding.
type persistedProofParameters struct {
	ProfileID                  credential.ProfileID `json:"profile_id,omitempty"`
	NCols                      int                  `json:"ncols,omitempty"`
	LVCSNCols                  int                  `json:"lvcs_ncols,omitempty"`
	NLeaves                    int                  `json:"nleaves,omitempty"`
	Ell                        int                  `json:"ell,omitempty"`
	EllPrime                   int                  `json:"ell_prime,omitempty"`
	Eta                        int                  `json:"eta,omitempty"`
	Theta                      int                  `json:"theta,omitempty"`
	Rho                        int                  `json:"rho,omitempty"`
	Kappa                      [4]int               `json:"kappa,omitempty"`
	AggregateROQueryCapLog2    float64              `json:"aggregate_ro_query_cap_log2,omitempty"`
	AggregateROQueryCapLog2Set bool                 `json:"aggregate_ro_query_cap_log2_set,omitempty"`
	DECSCollisionBits          int                  `json:"decs_collision_bits,omitempty"`
	DECSHashBits               int                  `json:"decs_hash_bits,omitempty"`
	DECSTapeBits               int                  `json:"decs_tape_bits,omitempty"`
	FSCollisionBits            int                  `json:"fs_collision_bits,omitempty"`
	FSOutputBits               int                  `json:"fs_output_bits,omitempty"`
	SaltBits                   int                  `json:"salt_bits,omitempty"`
	CompressedRows             int                  `json:"compressed_rows,omitempty"`
	TranscriptMode             string               `json:"transcript_mode,omitempty"`
	TranscriptOmissionMode     string               `json:"transcript_omission_mode,omitempty"`
	FixedTranscriptSize        bool                 `json:"fixed_transcript_size,omitempty"`
}

type holderSecretFile struct {
	Schema               string                       `json:"schema"`
	CredentialPublicPath string                       `json:"credential_public_path"`
	PRFParamsPath        string                       `json:"prf_params_path"`
	PackedNCols          int                          `json:"packed_ncols"`
	LVCSNCols            int                          `json:"lvcs_ncols,omitempty"`
	NLeaves              int                          `json:"nleaves,omitempty"`
	ProofParameters      *persistedProofParameters    `json:"smallwood,omitempty"`
	Omega                []uint64                     `json:"omega"`
	IntGenISIS           *intGenISISHolderWitnessSpec `json:"intgenisis,omitempty"`
}

type commitRequestFile struct {
	Schema               string                    `json:"schema"`
	CredentialPublicPath string                    `json:"credential_public_path"`
	PackedNCols          int                       `json:"packed_ncols,omitempty"`
	LVCSNCols            int                       `json:"lvcs_ncols,omitempty"`
	NLeaves              int                       `json:"nleaves,omitempty"`
	ProofParameters      *persistedProofParameters `json:"smallwood,omitempty"`
	Omega                []uint64                  `json:"omega"`
	Com                  [][]int64                 `json:"com"`
}

type preSignSubmissionFile struct {
	Schema               string `json:"schema"`
	CredentialPublicPath string `json:"credential_public_path"`
	// CanonicalProof is the retained proof encoded by the canonical wire codec.
	// The enclosing JSON base64 encoding is only artifact transport;
	// these bytes are decoded and reconstructed by PIOP against trusted public
	// inputs before use.
	CanonicalProof []byte `json:"canonical_proof,omitempty"`
}

type issueResponseFile struct {
	Schema               string    `json:"schema"`
	CredentialPublicPath string    `json:"credential_public_path"`
	MuSig                [][]int64 `json:"mu_sig,omitempty"`
	X0                   [][]int64 `json:"x0,omitempty"`
	X1                   [][]int64 `json:"x1,omitempty"`
	SigS1                []int64   `json:"sig_s1"`
	SigS2                []int64   `json:"sig_s2"`
	NTRUPublic           [][]int64 `json:"ntru_public,omitempty"`
}

type issuanceRuntime struct {
	ringQ      *ring.Ring
	publicPath string
	public     credential.PublicParams
	params     *credential.Params
	prfPath    string
	prfParams  *prf.Params
	opts       piop.ProfileConfig
	omega      []uint64
}

func requireIssuanceArtifactIdentity(kind, schema string) error {
	if schema == protocolid.IssuanceSchema {
		return nil
	}
	return fmt.Errorf("unsupported %s schema %q; require %q; rerun setup and issuance", kind, schema, protocolid.IssuanceSchema)
}

func validatePreSignSubmissionEncoding(submission preSignSubmissionFile) error {
	if err := requireIssuanceArtifactIdentity("issuance submission", submission.Schema); err != nil {
		return err
	}
	if len(submission.CanonicalProof) == 0 {
		return fmt.Errorf("issuance submission is missing retained canonical proof bytes")
	}
	return nil
}

func preSignSubmissionProof(
	submission preSignSubmissionFile,
	opts piop.ProfileConfig,
	prepared *piop.PreparedExecutionContext,
) (*piop.Proof, error) {
	if err := validatePreSignSubmissionEncoding(submission); err != nil {
		return nil, err
	}
	if prepared == nil {
		return nil, fmt.Errorf("missing prepared pre-sign context")
	}
	proof, err := piop.UnmarshalCanonicalProofPrepared(submission.CanonicalProof, prepared, opts.Recorder())
	if err != nil {
		return nil, fmt.Errorf("decode canonical pre-sign proof: %w", err)
	}
	return proof, nil
}

func persistedProofParametersFromConfig(opts piop.ProfileConfig) (*persistedProofParameters, error) {
	parameters, err := opts.Parameters()
	if err != nil {
		return nil, err
	}
	transcriptMode, transcriptOmissionMode := "", ""
	if profile, ok := credential.LookupProfile(parameters.ProfileID); ok {
		switch parameters.Phase {
		case string(protocolid.PhaseIssuance):
			transcriptMode = profile.Issuance.TranscriptMode
			transcriptOmissionMode = profile.Issuance.TranscriptOmissionMode
		case string(protocolid.PhaseShowing):
			transcriptMode = profile.Showing.TranscriptMode
			transcriptOmissionMode = profile.Showing.TranscriptOmissionMode
		}
	}
	return &persistedProofParameters{
		ProfileID:                  parameters.ProfileID,
		NCols:                      parameters.NCols,
		LVCSNCols:                  parameters.LVCSNCols,
		NLeaves:                    parameters.NLeaves,
		Ell:                        parameters.Ell,
		EllPrime:                   parameters.EllPrime,
		Eta:                        parameters.Eta,
		Theta:                      parameters.Theta,
		Rho:                        parameters.Rho,
		Kappa:                      parameters.Kappa,
		AggregateROQueryCapLog2:    parameters.AggregateROQueryCapLog2,
		AggregateROQueryCapLog2Set: parameters.AggregateROQueryCapIsSet,
		DECSCollisionBits:          parameters.DECSCollisionBits,
		DECSHashBits:               parameters.DECSHashBits,
		DECSTapeBits:               parameters.DECSTapeBits,
		FSCollisionBits:            parameters.FSCollisionBits,
		FSOutputBits:               parameters.FSOutputBits,
		SaltBits:                   parameters.SaltBits,
		CompressedRows:             parameters.CompressedRows,
		TranscriptMode:             transcriptMode,
		TranscriptOmissionMode:     transcriptOmissionMode,
		FixedTranscriptSize:        parameters.FixedTranscriptSize,
	}, nil
}
