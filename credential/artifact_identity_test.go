package credential

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageLedgersRejectUnknownFields(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, _, state, stateContext := testRetainedArtifacts(t, ProfileID("bq96-32-size"))
	bindings, err := deriveIntGenISISUsageBindings(state, stateContext)
	if err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	tests := []struct {
		name  string
		path  string
		value any
		load  func(string) error
	}{
		{
			name: "holder-usage", path: filepath.Join(directory, "holder-usage.json"),
			value: newIntGenISISHolderUsageState(bindings),
			load: func(path string) error {
				_, err := loadIntGenISISHolderUsageState(path, bindings)
				return err
			},
		},
		{
			name: "verifier-replay", path: filepath.Join(directory, "verifier-state.json"),
			value: newIntGenISISVerifierState(bindings),
			load: func(path string) error {
				_, err := loadIntGenISISVerifierState(path, bindings)
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wire, err := json.Marshal(test.value)
			if err != nil {
				t.Fatal(err)
			}
			wire = append([]byte(`{"unknown_field":1,`), wire[1:]...)
			if err := os.WriteFile(test.path, append(wire, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := test.load(test.path); err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("%s unknown-field error=%v", test.name, err)
			}
		})
	}
}

func TestCredentialStateRejectsMismatchedBindings(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, _, state, stateContext := testRetainedArtifacts(t, ProfileID("bq96-32-size"))
	wire, err := marshalIntGenISISState(state, stateContext)
	if err != nil {
		t.Fatal(err)
	}
	_, _, bindingWidth, err := validateIntGenISISStateContext(stateContext)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		offset int
	}{
		{name: "public-parameter", offset: len(intGenISISStateMagic)},
		{name: "verifier-key", offset: len(intGenISISStateMagic) + bindingWidth},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutated := append([]byte(nil), wire...)
			mutated[test.offset] ^= 1
			if _, err := unmarshalIntGenISISState(mutated, stateContext); err == nil || !strings.Contains(err.Error(), "binding mismatch") {
				t.Fatalf("mismatched credential-state binding error=%v", err)
			}
		})
	}
}
