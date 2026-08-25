package piop

import (
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func TestProfileConfigDerivesCompleteFailClosedOptions(t *testing.T) {
	profile, ok := credential.LookupProfile(credential.ProfileID("bq96-32-size"))
	if !ok {
		t.Fatal("missing retained profile")
	}
	recorder := NewPhaseRecorder()
	config, err := NewIssuanceProfileConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	config, err = config.WithExecution(ProofExecution{Recorder: recorder})
	if err != nil {
		t.Fatal(err)
	}
	if config.Recorder() != recorder {
		t.Fatal("execution binding discarded recorder")
	}
	if _, err := config.Parameters(); err != nil {
		t.Fatalf("derived options rejected: %v", err)
	}
	showing, err := NewShowingProfileConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	showingParams, err := showing.Parameters()
	if err != nil {
		t.Fatal(err)
	}
	if showingParams.SigShortnessEncoding != credential.IntGenISISShortnessEncoding5 {
		t.Fatalf("showing shortness encoding=%q", showingParams.SigShortnessEncoding)
	}
	contradictoryShowing := showing
	contradictoryShowing.options.SigShortnessEncoding = "unsupported"
	if _, err := contradictoryShowing.Parameters(); err == nil {
		t.Fatal("contradictory shortness encoding accepted")
	}

	contradictory := config
	contradictory.options.NLeaves++
	if _, err := contradictory.Parameters(); err == nil {
		t.Fatal("contradictory profile geometry accepted")
	}
	if _, err := (ProfileConfig{}).Parameters(); err == nil {
		t.Fatal("missing profile identity accepted")
	}
}

func TestRetainedPIOPRejectsUnsupportedDegree(t *testing.T) {
	if _, err := resolveProofRingDegree(512, 1024); err == nil {
		t.Fatal("unsupported PIOP degree accepted")
	}
}
