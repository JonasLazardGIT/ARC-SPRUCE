//go:build !darwin || !arm64 || !cgo || !spruce_arm64_native

package decs

import "errors"

var errNativeLeafBackendUnavailable = errors.New("decs: native leaf backend called in a scalar build")

func leafCommitBackendCapability() LeafCommitBackendInfo {
	return scalarLeafCommitBackend()
}

func nativeLeafBackendAvailable() bool { return false }

func (pr *Prover) commitInitFormalNativeLeafHashes(_ *leafHashTargets, _ commitInitOptions, _ int, _ formalEvalPlan) (leafCommitStats, bool, error) {
	return leafCommitStats{}, false, errNativeLeafBackendUnavailable
}
