package piop

import (
	decs "arc-spruce.invalid/artifact/decs"
	swDomain "arc-spruce.invalid/artifact/internal/domain"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type preparedCredentialBuild struct {
	ringQ                      *ring.Ring
	rows                       []*ring.Poly
	rowInputs                  []lvcs.RowInput
	rowLayout                  rowLayout
	decsParams                 decs.Params
	maskRowOffset              int
	witnessCount               int
	witnessNCols               int
	omega                      []uint64
	omegaWitness               []uint64
	domainPoints               []uint64
	preparedDomain             *swDomain.Prepared
	relationIdentity           string
	authenticatedRowProvenance bool
	showingReplay              *intGenISISShowingReplayConfig
	builtPK                    *lvcs.ProverKey
}

type credentialProofPipeline struct {
	public      publicInputs
	witness     witnessInputs
	constraints constraintShape
	options     proofConfig
	prepared    *preparedCredentialBuild
}

// credentialProofBuildState carries the ordered outputs of the retained
// validation, PCS, commitment, and Fiat--Shamir stages.
type credentialProofBuildState struct {
	public      publicInputs
	constraints constraintShape
	options     proofConfig
	prepared    *preparedCredentialBuild

	ringQ                *ring.Ring
	omega                []uint64
	omegaWitness         []uint64
	domainPoints         []uint64
	witnessNCols         int
	rows                 []*ring.Poly
	rowInputs            []lvcs.RowInput
	rowLayout            rowLayout
	decsParams           decs.Params
	witnessCount         int
	publicStatementBytes []byte

	maskDegree    int
	maskRowOffset int
	maskRowCount  int
	pcsGeometry   pcsGeometry
	smallField    *kf.Field
	smallOmegaS1  []uint64
	smallMuInv    []uint64
	smallNCols    int

	proofSalt    []byte
	rootHash     []byte
	proverKey    *lvcs.ProverKey
	oracleLayout lvcs.OracleLayout
}

func buildCredentialProofPrepared(pub publicInputs, wit witnessInputs, shape constraintShape, opts proofConfig, prepared *preparedCredentialBuild) (*Proof, error) {
	pipeline := credentialProofPipeline{
		public: pub, witness: wit, constraints: shape, options: opts,
		prepared: prepared,
	}
	return pipeline.build()
}

// build runs the retained stages in transcript and entropy order.
func (pipeline credentialProofPipeline) build() (*Proof, error) {
	state, err := pipeline.validateAndResolve()
	if err != nil {
		return nil, err
	}
	if err := state.preparePCSRows(); err != nil {
		return nil, err
	}
	if err := state.commitRows(); err != nil {
		return nil, err
	}
	defer state.proverKey.DecsProver.ReleaseTapes()
	return state.finalizeProof()
}

// VerifyWithConstraints replays the verifier transcript for a built proof.
