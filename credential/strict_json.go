package credential

import (
	"encoding/json"
	"fmt"

	"arc-spruce.invalid/artifact/internal/strictjson"
)

func decodeStrictArtifactJSON(data []byte, dst any, kind, wantSchema string) error {
	var envelope struct {
		Schema string `json:"schema"`
	}
	if err := strictjson.RejectDuplicateKeys(data); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	if envelope.Schema != wantSchema {
		return artifactSchemaError(kind, envelope.Schema, wantSchema)
	}
	return strictjson.Decode(data, dst)
}

func artifactSchemaError(kind, gotSchema, wantSchema string) error {
	return fmt.Errorf("unsupported %s schema=%q; require schema=%q; create a new workspace and rerun setup and issuance", kind, gotSchema, wantSchema)
}
