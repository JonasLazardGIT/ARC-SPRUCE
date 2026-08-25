//go:build integration

package workflow

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

const fixedEntropyBQ96Q32SizeIdentity = "16173cc534e45378f7e5c1c82ec2d22fb2081b3a4feb4969b42f8a10c98de3d2"

type fixedEntropyLifecycleCapture struct {
	result          RunProfileResult
	protocolHashes  map[string]string
	componentHashes map[string]string
	identity        string
}

// TestFixedEntropyProtocolIdentityBQ96Q32Size is a release-only worker-count
// differential for the smallest general-purpose profile. It is deliberately
// not presented as a full-catalog or backend differential:
//
//	go test -tags=integration ./workflow \
//	  -run '^TestFixedEntropyProtocolIdentityBQ96Q32Size$'
func TestFixedEntropyProtocolIdentityBQ96Q32Size(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing bq96-32-size profile")
	}
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("fixed lifecycle differential seed\x00" + profile.ID)
	workspace := filepath.Join(t.TempDir(), "run")
	run := func(label string, workers int) fixedEntropyLifecycleCapture {
		engine.entropy = deterministicTestEntropy{seed: seed}
		result, runErr := engine.RunProfile(context.Background(), RunProfileRequest{
			ProfileID: profile.ID, Workspace: workspace, Workers: workers,
		})
		if runErr != nil {
			t.Fatalf("%s lifecycle: %v", label, runErr)
		}
		if result.Issuance.Status != "pass" || result.Showing.Status != "pass" ||
			!result.Security.TamperRejected || !result.Security.ReplayRejected {
			t.Fatalf("%s lifecycle was not fully accepted: issuance=%s showing=%s tamper_rejected=%v replay_rejected=%v",
				label, result.Issuance.Status, result.Showing.Status,
				result.Security.TamperRejected, result.Security.ReplayRejected)
		}
		return captureFixedEntropyLifecycle(t, result)
	}

	oneWorker := run("one-worker", 1)
	if err := os.RemoveAll(workspace); err != nil {
		t.Fatalf("remove one-worker artifacts: %v", err)
	}
	parallel := run("parallel-15", 15)
	compareFixedEntropyLifecycles(t, oneWorker, parallel)
	if parallel.identity != fixedEntropyBQ96Q32SizeIdentity {
		t.Fatalf("fixed-entropy protocol identity=%s want %s components=%v",
			parallel.identity, fixedEntropyBQ96Q32SizeIdentity, parallel.componentHashes)
	}
}

func captureFixedEntropyLifecycle(t testing.TB, result RunProfileResult) fixedEntropyLifecycleCapture {
	t.Helper()
	if result.KeyGenerationMS <= 0 || result.KeyGenerationMS > result.SetupMS {
		t.Fatalf("invalid pure key-generation timing=%f setup=%f", result.KeyGenerationMS, result.SetupMS)
	}
	if result.MessageSigningMS <= 0 || result.MessageSigningMS > result.Issuance.ComponentsMS["issuer_operation_total"] {
		t.Fatalf("invalid pure message-signing timing=%f issuer=%f", result.MessageSigningMS, result.Issuance.ComponentsMS["issuer_operation_total"])
	}
	profile, ok := credential.LookupProfile(result.ProfileID)
	if !ok {
		t.Fatalf("unknown result profile %q", result.ProfileID)
	}
	paths, err := prepareWorkspace(profile, result.OutputDir)
	if err != nil {
		t.Fatal(err)
	}
	var submission preSignSubmissionFile
	if err := readJSONFile(paths.Submission, &submission); err != nil {
		t.Fatal(err)
	}
	state, err := os.ReadFile(paths.CredentialState)
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := os.ReadFile(paths.Presentation)
	if err != nil {
		t.Fatal(err)
	}
	if result.Showing.ProofBytes <= 0 || result.Showing.ProofBytes > len(presentation) {
		t.Fatalf("invalid showing proof bytes=%d presentation=%d", result.Showing.ProofBytes, len(presentation))
	}
	showingProof := presentation[len(presentation)-result.Showing.ProofBytes:]
	return fixedEntropyLifecycleCapture{
		result:          result,
		protocolHashes:  fixedEntropyProtocolHashes(t, result.Artifacts),
		componentHashes: fixedEntropyComponentHashes(submission.CanonicalProof, showingProof, state, presentation),
		identity:        fixedEntropyProtocolIdentity(result, submission.CanonicalProof, showingProof, state, presentation),
	}
}

func fixedEntropyComponentHashes(issuanceProof, showingProof, state, presentation []byte) map[string]string {
	values := map[string][]byte{
		"issuance_proof": issuanceProof,
		"showing_proof":  showingProof,
		"state":          state,
		"presentation":   presentation,
	}
	out := make(map[string]string, len(values))
	for name, value := range values {
		digest := sha256.Sum256(value)
		out[name] = hex.EncodeToString(digest[:])
	}
	return out
}

func fixedEntropyProtocolHashes(t testing.TB, artifacts map[string]string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(artifacts))
	for role, path := range artifacts {
		// The separately persisted NTRU audit bundle carries a wall-clock
		// timestamp. Its signed coefficients are compared through the issue
		// response and credential state instead.
		if role == "ntru_signature" || role == "signature" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s artifact: %v", role, err)
		}
		digest := sha256.Sum256(data)
		out[role] = hex.EncodeToString(digest[:])
	}
	return out
}

func fixedEntropyProtocolIdentity(result RunProfileResult, issuanceProof, showingProof, state, presentation []byte) string {
	identity := sha256.New()
	writePart := func(value []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = identity.Write(length[:])
		_, _ = identity.Write(value)
	}
	writeUint64 := func(value uint64) {
		var word [8]byte
		binary.BigEndian.PutUint64(word[:], value)
		writePart(word[:])
	}
	writePart([]byte("spruce fixed-entropy protocol identity\x00"))
	writePart([]byte(result.ProfileID))
	writePart([]byte(result.ManifestDigest))
	writePart(issuanceProof)
	writePart(showingProof)
	writePart(state)
	writePart(presentation)
	for _, value := range []int{
		len(state),
		result.Issuance.ProofBytes,
		result.Showing.ProofBytes,
		result.PresentationBytes,
		result.Issuance.PaperBytes,
		result.Showing.PaperBytes,
	} {
		writeUint64(uint64(value))
	}
	for _, phase := range []PhaseSummary{result.Issuance, result.Showing} {
		for _, counter := range phase.FSCounters {
			writeUint64(counter)
		}
		for _, width := range phase.ObservedFSBits {
			writeUint64(uint64(width))
		}
		writeUint64(uint64(phase.FSOutputBits))
		writeUint64(uint64(phase.ProofBytes))
	}
	return hex.EncodeToString(identity.Sum(nil))
}

func compareFixedEntropyLifecycles(t testing.TB, baseline, fast fixedEntropyLifecycleCapture) {
	t.Helper()
	if baseline.result.ProfileID != fast.result.ProfileID || baseline.result.ManifestDigest != fast.result.ManifestDigest {
		t.Fatalf("runtime policy changed profile identity: baseline=%s/%s fast=%s/%s",
			baseline.result.ProfileID, baseline.result.ManifestDigest, fast.result.ProfileID, fast.result.ManifestDigest)
	}
	if !reflect.DeepEqual(baseline.protocolHashes, fast.protocolHashes) {
		t.Fatalf("runtime policy changed canonical protocol artifacts\nbaseline=%v\nfast=%v", baseline.protocolHashes, fast.protocolHashes)
	}
	if baseline.result.PresentationBytes != fast.result.PresentationBytes {
		t.Fatalf("runtime policy changed presentation size: baseline=%d fast=%d", baseline.result.PresentationBytes, fast.result.PresentationBytes)
	}
	phasePairs := []struct {
		name           string
		baseline, fast PhaseSummary
	}{
		{name: "issuance", baseline: baseline.result.Issuance, fast: fast.result.Issuance},
		{name: "showing", baseline: baseline.result.Showing, fast: fast.result.Showing},
	}
	for _, pair := range phasePairs {
		if pair.baseline.FSCounters != pair.fast.FSCounters ||
			pair.baseline.ObservedFSBits != pair.fast.ObservedFSBits ||
			pair.baseline.FSOutputBits != pair.fast.FSOutputBits ||
			pair.baseline.ProofBytes != pair.fast.ProofBytes {
			t.Fatalf("runtime policy changed %s transcript identity: baseline counters=%v FS=%v/%d bytes=%d; fast counters=%v FS=%v/%d bytes=%d",
				pair.name, pair.baseline.FSCounters, pair.baseline.ObservedFSBits, pair.baseline.FSOutputBits, pair.baseline.ProofBytes,
				pair.fast.FSCounters, pair.fast.ObservedFSBits, pair.fast.FSOutputBits, pair.fast.ProofBytes)
		}
	}
	if baseline.identity != fast.identity {
		t.Fatalf("runtime policy changed fixed-entropy identity: baseline=%s fast=%s", baseline.identity, fast.identity)
	}
}
