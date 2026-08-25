package piop

import "arc-spruce.invalid/artifact/credential"

// intGenISISReplayProjection is the sole retained showing replay projection.
const intGenISISReplayProjection = credential.IntGenISISReplayProjection

func intGenISISProjectionModeFromLayout(l *intGenISISShowingRowLayout) string {
	if l == nil {
		return ""
	}
	return l.ReplayProjection
}

func intGenISISProjectionUsesProjectedUYHat(l *intGenISISShowingRowLayout) bool {
	return l != nil && l.ReplayProjection == intGenISISReplayProjection
}

func intGenISISProjectionDerivesYView(l *intGenISISShowingRowLayout) bool {
	return l != nil && l.ReplayProjection == intGenISISReplayProjection
}

func intGenISISProjectionUsesDigitOnlyU(l *intGenISISShowingRowLayout) bool {
	return l != nil && l.ReplayProjection == intGenISISReplayProjection
}
