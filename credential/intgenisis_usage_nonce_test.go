package credential

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

func testHiddenNoncePresentation(t testing.TB) (PublicParams, IntGenISISVerifierKey, IntGenISISState, IntGenISISStateCodecContext, IntGenISISPresentation, IntGenISISPresentationCodecParameters) {
	t.Helper()
	_, public, key, state, stateParams := testRetainedArtifacts(t, ProfileID("bq96-32-size"))
	tagLen, ok := IntGenISISPRFProfileTagElements(public.PRFProfile)
	if !ok {
		t.Fatal("missing test PRF profile")
	}
	presentation := IntGenISISPresentation{
		Tag:            make([]int64, tagLen),
		CanonicalProof: append(append([]byte(nil), intGenISISCanonicalShowingProofHeader[:]...), 0),
	}
	presentationParams, err := IntGenISISPresentationCodecParametersFor(public, key)
	if err != nil {
		t.Fatal(err)
	}
	return public, key, state, stateParams, presentation, presentationParams
}

func TestHolderNonceReservationSupportsArbitraryOrderAndRejectsReuse(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, state, stateParams, _, _ := testHiddenNoncePresentation(t)
	path := filepath.Join(t.TempDir(), "holder-nonces.json")
	for _, nonce := range []uint8{15, 0, 9, 2} {
		if err := reserveIntGenISISNonce(path, state, stateParams, nonce); err != nil {
			t.Fatalf("reserve nonce %d: %v", nonce, err)
		}
	}
	if err := reserveIntGenISISNonce(path, state, stateParams, 9); err == nil {
		t.Fatal("duplicate nonce was accepted")
	}
	if err := reserveIntGenISISNonce(path, state, stateParams, 16); err == nil {
		t.Fatal("nonce 16 was accepted")
	}
	bindings, err := deriveIntGenISISUsageBindings(state, stateParams)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := loadIntGenISISHolderUsageState(path, bindings)
	if err != nil {
		t.Fatal(err)
	}
	want := uint16(1)<<15 | uint16(1)<<0 | uint16(1)<<9 | uint16(1)<<2
	if usage.UsedNonceMask != want {
		t.Fatalf("used nonce mask=%016b want %016b", usage.UsedNonceMask, want)
	}
}

func TestHolderNonceReservationIsAtomicAndBurnsOnProverFailure(t *testing.T) {
	chdirForCredentialTest(t)
	public, key, state, stateParams, _, _ := testHiddenNoncePresentation(t)
	path := filepath.Join(t.TempDir(), "holder-nonces.json")
	const contenders = 12
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := reserveIntGenISISNonce(path, state, stateParams, 4); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent nonce reservations succeeded %d times, want 1", successes.Load())
	}

	var proverCalls atomic.Int32
	_, err := CreatePresentation(public, key, state, stateParams, 7, path, func(_ uint8) ([]int64, []byte, error) {
		proverCalls.Add(1)
		return nil, nil, errors.New("injected prover failure")
	})
	if err == nil {
		t.Fatal("injected prover failure was accepted")
	}
	_, err = CreatePresentation(public, key, state, stateParams, 7, path, func(_ uint8) ([]int64, []byte, error) {
		proverCalls.Add(1)
		return nil, nil, nil
	})
	if err == nil {
		t.Fatal("nonce burned by failed prover was reusable")
	}
	if proverCalls.Load() != 1 {
		t.Fatalf("prover called %d times after burn, want 1", proverCalls.Load())
	}
}

func TestVerifierAcceptedTagSetRejectsConcurrentGlobalReplay(t *testing.T) {
	chdirForCredentialTest(t)
	public, key, _, _, presentation, _ := testHiddenNoncePresentation(t)
	path := filepath.Join(t.TempDir(), "accepted-tags.json")
	verify := func(got IntGenISISPresentation, _ IntGenISISPresentationCodecParameters) (bool, error) {
		return reflect.DeepEqual(got, presentation), nil
	}
	const contenders = 12
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			accepted, err := VerifyAndAccept(presentation, public, key, path, verify)
			if err == nil && accepted {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent duplicate tag accepted %d times, want 1", successes.Load())
	}
}

func TestPresentationWireContainsOnlyTagAndProofAndRejectsInvalidMagic(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, _, _, presentation, params := testHiddenNoncePresentation(t)
	if got := reflect.TypeOf(IntGenISISPresentation{}).NumField(); got != 2 {
		t.Fatalf("presentation fields=%d want exactly tag and canonical proof", got)
	}
	wire, err := MarshalIntGenISISPresentation(presentation, params)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := unmarshalIntGenISISPresentation(wire, params)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, presentation) {
		t.Fatal("presentation round trip changed tag or proof")
	}
	invalid := append([]byte(nil), wire...)
	invalid[0] ^= 1
	if _, err := unmarshalIntGenISISPresentation(invalid, params); err == nil {
		t.Fatal("invalid presentation magic was accepted")
	}
}

func TestUsageLedgersRejectInvalidSchemas(t *testing.T) {
	chdirForCredentialTest(t)
	_, _, state, stateParams, _, presentationParams := testHiddenNoncePresentation(t)
	holderBindings, err := deriveIntGenISISUsageBindings(state, stateParams)
	if err != nil {
		t.Fatal(err)
	}
	verifierBindings, err := deriveIntGenISISVerifierBindings(presentationParams)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tests := []struct {
		name  string
		path  string
		value any
		load  func(string) error
	}{
		{
			name: "holder", path: filepath.Join(dir, "holder.json"),
			value: func() holderUsageState {
				state := newIntGenISISHolderUsageState(holderBindings)
				state.Schema = "invalid"
				return state
			}(),
			load: func(path string) error { _, err := loadIntGenISISHolderUsageState(path, holderBindings); return err },
		},
		{
			name: "verifier", path: filepath.Join(dir, "verifier.json"),
			value: func() verifierUsageState {
				state := newIntGenISISVerifierState(verifierBindings)
				state.Schema = "invalid"
				return state
			}(),
			load: func(path string) error { _, err := loadIntGenISISVerifierState(path, verifierBindings); return err },
		},
	}
	for _, test := range tests {
		wire, err := json.Marshal(test.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(test.path, append(wire, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := test.load(test.path); err == nil {
			t.Fatalf("invalid %s usage schema was accepted", test.name)
		}
	}
}
