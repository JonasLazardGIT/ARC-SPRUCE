package lvcs

import (
	"arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func testCommitmentContext(salt []byte) decs.CommitmentContext {
	return decs.CommitmentContext{
		Identity: protocolid.Binding{
			ProfileID:      "bq96-32-size",
			ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Phase:          protocolid.PhaseIssuance,
			Relation:       protocolid.RelationIntGenISIS,
			Layout:         protocolid.LayoutIntGenISISSemanticMessage,
		},
		Role: decs.CommitmentRoleMain,
		Salt: append([]byte(nil), salt...),
	}
}
