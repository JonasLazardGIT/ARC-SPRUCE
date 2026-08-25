package piop

import (
	"io"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

type proofConfig struct {
	// Protocol identity is explicit at every proof boundary. ProfileID is the
	// sole selectable name; the manifest digest completes the canonical
	// identity and are absorbed into every protocol domain.
	ProfileID      credential.ProfileID
	ManifestDigest string
	Phase          protocolid.Phase
	RelationID     string
	LayoutID       string

	Rho      int
	EllPrime int
	Ell      int
	Eta      int
	NLeaves  int
	Theta    int
	// RingDegree is fixed to the retained degree-1024 parameter set.
	RingDegree        int
	Kappa             [4]int
	DECSCollisionBits int
	DECSHashBits      int
	DECSTapeBits      int
	FSCollisionBits   int
	// FSOutputBits is the exact per-round SHAKE-256 output width and must equal
	// both FSCollisionBits and DECSHashBits.
	FSOutputBits int `json:"fs_output_bits,omitempty"`
	// AggregateROQueryCapLog2 is log2(Q) for the single aggregate random-oracle
	// budget spanning every domain and both credential phases in retained.
	AggregateROQueryCapLog2    float64
	AggregateROQueryCapLog2Set bool `json:"-"`
	SaltBits                   int
	NCols                      int
	LVCSNCols                  int
	Lambda                     int
	// SigShortnessEncoding selects one closed exact-interval encoding. Its
	// radices, weights, digit count, and offset are derived protocol constants.
	SigShortnessEncoding credential.SigShortnessEncoding
	// IntGenISISMSECompression selects the IntGenISIS ternary carrier
	// compression level for showing-time M/s/e coefficient rows. Level 0 keeps
	// the uncompressed rows; bounded-range B>1 profiles reject level k>0.
	IntGenISISMSECompression int
	// FixedTranscriptSize selects fixed-width DECS openings for stable maintained
	// proof-size reporting. It does not change the algebraic statement.
	FixedTranscriptSize bool
	PhaseRecorder       *PhaseRecorder `json:"-"`
	// ExecutionPolicy is local scheduling metadata only. It is excluded from
	// manifests, Fiat--Shamir input, proof formats, and canonical encodings.
	ExecutionPolicy ExecutionPolicy `json:"-"`
	// Entropy is a proof-local, non-transcript-bound randomness source. Nil
	// selects crypto/rand.Reader; tests and benchmarks may inject a reader.
	Entropy io.Reader `json:"-"`
}

// ProofExecution contains only local execution controls. It is never included
// in a manifest, transcript domain, prepared-context identity, or proof wire.
type ProofExecution struct {
	Recorder *PhaseRecorder
	Policy   ExecutionPolicy
	Entropy  io.Reader
}

// ProfileParameters is an immutable snapshot of the profile-derived values
// exposed to orchestration code. Mutating the returned value cannot change a
// ProfileConfig.
type ProfileParameters struct {
	ProfileID      credential.ProfileID
	ManifestDigest string
	Phase          string
	RelationID     string
	LayoutID       string

	Rho                      int
	EllPrime                 int
	Ell                      int
	Eta                      int
	NLeaves                  int
	Theta                    int
	RingDegree               int
	Kappa                    [4]int
	DECSCollisionBits        int
	DECSHashBits             int
	DECSTapeBits             int
	FSCollisionBits          int
	FSOutputBits             int
	AggregateROQueryCapLog2  float64
	AggregateROQueryCapIsSet bool
	SaltBits                 int
	NCols                    int
	LVCSNCols                int
	Lambda                   int
	SigShortnessEncoding     credential.SigShortnessEncoding
	CompressedRows           int
	FixedTranscriptSize      bool
}

// ProfileConfig is the opaque, validated configuration for one catalog
// profile and one credential phase. Its zero value is invalid.
type ProfileConfig struct {
	options proofConfig
}

// NewIssuanceProfileConfig constructs the issuance configuration fixed by a
// validated catalog profile.
func NewIssuanceProfileConfig(profile credential.Profile) (ProfileConfig, error) {
	return newPublicProfileConfig(profile, protocolid.PhaseIssuance)
}

// NewShowingProfileConfig constructs the showing configuration fixed by a
// validated catalog profile.
func NewShowingProfileConfig(profile credential.Profile) (ProfileConfig, error) {
	return newPublicProfileConfig(profile, protocolid.PhaseShowing)
}

func newPublicProfileConfig(profile credential.Profile, phase protocolid.Phase) (ProfileConfig, error) {
	options, err := newProfileProofConfig(profile, phase)
	if err != nil {
		return ProfileConfig{}, err
	}
	return ProfileConfig{options: options}, nil
}

// WithExecution returns a copy using the supplied local execution controls.
// The cryptographic configuration is unchanged.
func (config ProfileConfig) WithExecution(execution ProofExecution) (ProfileConfig, error) {
	if err := validateProfileDerivedOptions(config.options); err != nil {
		return ProfileConfig{}, err
	}
	if err := execution.Policy.Validate(); err != nil {
		return ProfileConfig{}, err
	}
	config.options.PhaseRecorder = execution.Recorder
	config.options.ExecutionPolicy = execution.Policy
	config.options.Entropy = execution.Entropy
	return config, nil
}

// Parameters returns a detached snapshot of the transcript-bound profile
// parameters.
func (config ProfileConfig) Parameters() (ProfileParameters, error) {
	if err := validateProfileDerivedOptions(config.options); err != nil {
		return ProfileParameters{}, err
	}
	opts := config.options
	return ProfileParameters{
		ProfileID:                opts.ProfileID,
		ManifestDigest:           opts.ManifestDigest,
		Phase:                    string(opts.Phase),
		RelationID:               opts.RelationID,
		LayoutID:                 opts.LayoutID,
		Rho:                      opts.Rho,
		EllPrime:                 opts.EllPrime,
		Ell:                      opts.Ell,
		Eta:                      opts.Eta,
		NLeaves:                  opts.NLeaves,
		Theta:                    opts.Theta,
		RingDegree:               opts.RingDegree,
		Kappa:                    opts.Kappa,
		DECSCollisionBits:        opts.DECSCollisionBits,
		DECSHashBits:             opts.DECSHashBits,
		DECSTapeBits:             opts.DECSTapeBits,
		FSCollisionBits:          opts.FSCollisionBits,
		FSOutputBits:             opts.FSOutputBits,
		AggregateROQueryCapLog2:  opts.AggregateROQueryCapLog2,
		AggregateROQueryCapIsSet: opts.AggregateROQueryCapLog2Set,
		SaltBits:                 opts.SaltBits,
		NCols:                    opts.NCols,
		LVCSNCols:                opts.LVCSNCols,
		Lambda:                   opts.Lambda,
		SigShortnessEncoding:     opts.SigShortnessEncoding,
		CompressedRows:           opts.IntGenISISMSECompression,
		FixedTranscriptSize:      opts.FixedTranscriptSize,
	}, nil
}

// Recorder returns the optional operational phase recorder.
func (config ProfileConfig) Recorder() *PhaseRecorder {
	return config.options.PhaseRecorder
}
