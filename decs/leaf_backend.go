package decs

const DefaultLeafChunkLeaves = 256

// LeafCommitBackendInfo identifies operational code selected for DECS leaf
// evaluation and hashing. It is evidence metadata and never transcript input.
type LeafCommitBackendInfo struct {
	Name             string `json:"name"`
	FormalEvaluation string `json:"formal_evaluation"`
	LeafSHAKE        string `json:"leaf_shake"`
	BatchWidth       int    `json:"batch_width"`
	ChunkLeaves      int    `json:"chunk_leaves"`
	Native           bool   `json:"native"`
	FallbackPolicy   string `json:"fallback_policy"`
}

// ActiveLeafCommitBackend reports the build/runtime capability. A particular
// commit additionally records whether its plan used that capability.
func ActiveLeafCommitBackend() LeafCommitBackendInfo {
	return leafCommitBackendCapability()
}

type leafCommitStats struct {
	backend        LeafCommitBackendInfo
	nativeBatches  int64
	scalarTail     int64
	formalRows     int64
	formalDegree   int64
	fallbackReason string
}

type commitEvidenceRecorder interface {
	RecordMetadata(key, value string)
	RecordCount(label string, value int64)
}

func recordLeafCommitEvidence(recorder CommitPhaseRecorder, stats leafCommitStats) {
	evidence, ok := recorder.(commitEvidenceRecorder)
	if !ok || evidence == nil {
		return
	}
	evidence.RecordMetadata("decs.leaf_backend", stats.backend.Name)
	evidence.RecordMetadata("decs.formal_backend", stats.backend.FormalEvaluation)
	evidence.RecordMetadata("decs.leaf_shake_backend", stats.backend.LeafSHAKE)
	if stats.fallbackReason != "" {
		evidence.RecordMetadata("decs.fallback_reason", stats.fallbackReason)
		evidence.RecordCount("decs.fallback_commits", 1)
	}
	evidence.RecordCount("decs.native_batches", stats.nativeBatches)
	evidence.RecordCount("decs.scalar_tail_leaves", stats.scalarTail)
	evidence.RecordCount("decs.formal_rows", stats.formalRows)
	evidence.RecordCount("decs.formal_degree", stats.formalDegree)
}

func scalarLeafCommitBackend() LeafCommitBackendInfo {
	return LeafCommitBackendInfo{
		Name: "go-scalar-shake256", FormalEvaluation: formalEvaluationBackendScalar,
		LeafSHAKE: "go-shake256-x1", BatchWidth: 1, ChunkLeaves: DefaultLeafChunkLeaves,
		Native: false, FallbackPolicy: "scalar-reference",
	}
}
