// Package sourcedata embeds the reviewed runtime parameter sources required by
// an installed spruce executable. The JSON files remain in this directory as
// human-auditable source material and are validated by their consumers.
package sourcedata

import _ "embed"

//go:embed Parameters.json
var parametersJSON []byte

// ParametersJSON returns an owned copy of the embedded NTRU parameter source.
func ParametersJSON() []byte {
	return append([]byte(nil), parametersJSON...)
}
