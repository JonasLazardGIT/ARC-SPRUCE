package piop

import (
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func TestShowingReplayRejectsNonretainedLayoutIdentity(t *testing.T) {
	public := publicInputs{IntGenISIS: true, HashInputBound: credential.IntGenISISHashInputBound}
	tests := []struct {
		name   string
		layout rowLayout
		want   string
	}{
		{name: "missing", want: "missing IntGenISIS showing layout"},
		{name: "kind", layout: rowLayout{IntGenISISShowing: &intGenISISShowingRowLayout{LayoutKind: "invalid"}}, want: "unsupported IntGenISIS showing layout"},
		{name: "projection", layout: rowLayout{IntGenISISShowing: &intGenISISShowingRowLayout{LayoutKind: intGenISISShowingLayout, ReplayProjection: "invalid"}}, want: "requires projection"},
		{name: "source", layout: rowLayout{IntGenISISShowing: &intGenISISShowingRowLayout{LayoutKind: intGenISISShowingLayout, ReplayProjection: intGenISISReplayProjection}}, want: "requires retained hash source carriers"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateIntGenISISShowingReplayInputs(new(ring.Ring), public, test.layout, nil, nil)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v want substring %q", err, test.want)
			}
		})
	}
}
