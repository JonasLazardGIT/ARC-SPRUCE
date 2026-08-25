package prf

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCanonicalTargetParamsBindEveryExecutedConstant(t *testing.T) {
	for _, profile := range []EmbeddedProfileID{EmbeddedProfileTag10, EmbeddedProfileTag13} {
		t.Run(string(profile), func(t *testing.T) {
			params, canonical, err := LoadEmbeddedParams(profile)
			if err != nil {
				t.Fatal(err)
			}
			if len(canonical) == 0 {
				t.Fatal("empty canonical PRF profile")
			}

			// A semantically identical JSON re-encoding has the same canonical
			// profile even though its file bytes/whitespace differ.
			reencoded, err := json.Marshal(params)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := loadParams(bytes.NewReader(reencoded))
			if err != nil {
				t.Fatal(err)
			}
			same, err := CanonicalParamsBytes(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(canonical, same) {
				t.Fatal("canonical PRF profile depends on JSON formatting")
			}

			decoded.CInt[0] = (decoded.CInt[0] + 1) % decoded.Q
			mutated, err := CanonicalParamsBytes(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(canonical, mutated) {
				t.Fatal("canonical PRF profile did not bind a round constant")
			}
		})
	}
}
