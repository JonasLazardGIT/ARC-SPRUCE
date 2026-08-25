//go:build arc_native_leaf_all_presets && integration

package workflow

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/decs"
)

var nativeLeafExpectedIdentities = map[credential.ProfileID]string{
	credential.ProfileID("bq96-32-size"):          "aabf1a6addb4ef2410dabd3b2e16de963bb611aac4de00ad8048233e19186266",
	credential.ProfileID("bq96-32-balanced"):      "01958e5c922e548b86abdf3ab865f9a466121bc87376d81f1cb134350b25dce0",
	credential.ProfileID("bq96-32-speed"):         "db66062a3aaebcb8f31452c68b8130647214fffa2d306fdbff896aa4937037d6",
	credential.ProfileID("bq96-32-high-grinding"): "36037ce5f35ed09cd07932b6e359c574bf3aeef369f6b7e5dba5baa1e30086cd",
	credential.ProfileID("bq96-96-size"):          "c152aa50abcaa224edd1c5696faa4ca0643b4e0b2a3d37546c8ccddb5feb4fc5",
	credential.ProfileID("bq96-96-balanced"):      "178a30835d1d57fdccffe063acbe4518177bca9d3c17bfb7cdd9c154a589cddf",
	credential.ProfileID("bq96-96-speed"):         "77173e24b8f3d0d289a879ff4d27a5e8d0b1fc049db648197ee861381b4260d5",
	credential.ProfileID("wf128-size"):            "151058f0c09e7798f2f2bd1349ab6a8b14fce602d487c8e6a26bc366d3abf470",
	credential.ProfileID("wf128-balanced"):        "cd20fc7df1a0c46b178473d14ebb418a8f87b011e59a3dc7374032eb8c1f5a42",
	credential.ProfileID("wf128-speed"):           "bdb63b0b707028b45ce6cc382839b155220425d21c57ff3c5c4a425dc623e8df",
	credential.ProfileID("wf128-high-grinding"):   "7c11785a336e4342ffccc75be91d0dba003a9bfdcba88121313a1447858ebc5d",
	credential.ProfileID("bq128-64-size"):         "df489ee85387c2de2fd232a46e11228fc763e78e4501e139e8fbd28261f677ec",
	credential.ProfileID("bq128-64-balanced"):     "d9d7a58306fc6951d0d2d1a39e90f4345eceee517068f12b5f3da4f961af9598",
	credential.ProfileID("bq128-64-speed"):        "01083f2247687de27f849d65aa988734d77293ad2e849f021e65ddc2356284f9",
	credential.ProfileID("bq128-128-size"):        "5f8938993e30437fb69ff112cc58aad47db94fce53300036573d729fc9bf6584",
	credential.ProfileID("bq128-128-balanced"):    "4929ed0f054780637a39c334f2df89ea2853c85e03fef62be05c353303846e29",
	credential.ProfileID("bq128-128-speed"):       "446b3ae21dd725e369139d0c10ef59fbb22763d82301c91921806eb071d7ecd4",
}

// TestFixedEntropyAllRetainedBackendIdentities emits protocol identities for
// the retained catalog. SPRUCE_ARC_NATIVE_PROFILE may select one profile
// so the external validator can isolate failures and preserve one log per run.
func TestFixedEntropyAllRetainedBackendIdentities(t *testing.T) {
	selected := credential.ProfileID(os.Getenv("SPRUCE_ARC_NATIVE_PROFILE"))
	matched := selected == ""
	for _, profile := range credential.Profiles() {
		profileID := profile.ID
		if selected != "" && selected != profileID {
			continue
		}
		matched = true
		t.Run(string(profileID), func(t *testing.T) {
			engine, err := New(EngineOptions{})
			if err != nil {
				t.Fatal(err)
			}
			engine.entropy = deterministicTestEntropy{seed: []byte("all-presets native-leaf differential v1\x00" + profileID)}
			result, err := engine.RunProfile(context.Background(), RunProfileRequest{
				ProfileID: profileID,
				Workspace: filepath.Join(t.TempDir(), "lifecycle"),
				Workers:   15,
			})
			if err != nil {
				t.Fatal(err)
			}
			backend := decs.ActiveLeafCommitBackend()
			for phaseName, phase := range map[string]PhaseSummary{"issuance": result.Issuance, "showing": result.Showing} {
				if backend.Native {
					if phase.Metadata["decs.leaf_backend"] != backend.Name || phase.Counters["decs.native_batches"] <= 0 || phase.Counters["decs.fallback_commits"] != 0 {
						t.Fatalf("%s did not use native leaf backend: metadata=%v counters=%v", phaseName, phase.Metadata, phase.Counters)
					}
				} else if phase.Counters["decs.native_batches"] != 0 || phase.Counters["decs.fallback_commits"] != 0 {
					t.Fatalf("%s scalar evidence is inconsistent: metadata=%v counters=%v", phaseName, phase.Metadata, phase.Counters)
				}
			}
			capture := captureFixedEntropyLifecycle(t, result)
			if capture.identity != nativeLeafExpectedIdentities[profileID] {
				t.Fatalf("fixed-entropy protocol identity=%s want %s", capture.identity, nativeLeafExpectedIdentities[profileID])
			}
			record := struct {
				Profile         credential.ProfileID       `json:"profile"`
				Backend         decs.LeafCommitBackendInfo `json:"backend"`
				Identity        string                     `json:"identity"`
				ProtocolHashes  map[string]string          `json:"protocol_hashes"`
				ComponentHashes map[string]string          `json:"component_hashes"`
			}{
				Profile: profileID, Backend: backend, Identity: capture.identity,
				ProtocolHashes: capture.protocolHashes, ComponentHashes: capture.componentHashes,
			}
			encoded, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("ARC_FIXED_ENTROPY_PRESET_JSON %s", encoded)
		})
	}
	if !matched {
		t.Fatalf("SPRUCE_ARC_NATIVE_PROFILE %q is not a retained profile", selected)
	}
}
