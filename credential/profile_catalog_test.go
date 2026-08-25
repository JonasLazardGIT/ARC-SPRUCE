package credential

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

func TestCommitmentSecurityUsesExactAllTernaryDifferenceDomain(t *testing.T) {
	security := ternary1024IntGenISISCommitmentSecurity()
	if security.HidingAssumption != IntGenISISCommitmentHidingAssumption ||
		security.BindingAssumption != IntGenISISCommitmentBindingAssumption {
		t.Fatalf("unexpected commitment assumptions: %+v", security)
	}
	if math.Abs(security.MSISBindingL2Bound*security.MSISBindingL2Bound-12288) > 1e-9 ||
		security.MSISBindingLinfBound != 2 {
		t.Fatalf("all-ternary binding norms l2=%g linf=%d want sqrt(12288),2", security.MSISBindingL2Bound, security.MSISBindingLinfBound)
	}
	wantDifferenceBits := float64(3*1024) * math.Log2(5)
	if math.Abs(security.BindingDiffSpaceBits-wantDifferenceBits) > 1e-9 {
		t.Fatalf("binding difference-space bits=%g want %g", security.BindingDiffSpaceBits, wantDifferenceBits)
	}
	if !security.MSISBindingInfinite || security.MSISBindingBits != 0 {
		t.Fatalf("binding estimator result must remain diagnostic/no-finite-attack: %+v", security)
	}
}

const (
	estimatorScriptSHA256 = "cba767195fc640152b1b3ad9a061b458865d006a38a2c5cab3018f09cad33c4b"
)

func TestEstimatorReproductionBinding(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "tools", "intgenisis_lattice_security_estimator.py"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != estimatorScriptSHA256 {
		t.Fatalf("estimator script digest=%s want %s", got, estimatorScriptSHA256)
	}
	if intGenISISCommitmentEstimatorCommit != "3e48ef421ec256afddb3e7d2249a77eab6e9ba12" ||
		intGenISISCommitmentEstimatorScriptSHA256 != estimatorScriptSHA256 ||
		intGenISISCommitmentEstimatorSemanticDigest != "1604edc09a79e4697506a7edd62fcdfb05c5f1304fc284cd02e773b3dddf56ac" {
		t.Fatal("estimator source binding is incomplete")
	}
}

type expectedProfileGeometry struct {
	id       ProfileID
	target   SecurityTarget
	goal     OptimizationGoal
	issuance [5]int
	showing  [5]int
	iKappa   [4]int
	sKappa   [4]int
	encoding SigShortnessEncoding
}

func TestProfilesPreserveLockedSeventeen(t *testing.T) {
	chdirForCredentialTest(t)
	want := []expectedProfileGeometry{
		{ProfileID("bq96-32-size"), TargetBQ96Q32, GoalSize, [5]int{32, 753080, 38, 7, 8}, [5]int{41, 944721, 45, 7, 8}, [4]int{6, 0, 0, 13}, [4]int{9, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-32-balanced"), TargetBQ96Q32, GoalBalanced, [5]int{32, 105433, 33, 7, 10}, [5]int{41, 315635, 42, 7, 9}, [4]int{12, 0, 0, 13}, [4]int{2, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-32-speed"), TargetBQ96Q32, GoalSpeed, [5]int{32, 19373, 30, 7, 13}, [5]int{49, 75677, 42, 7, 11}, [4]int{0, 0, 0, 11}, [4]int{1, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-32-high-grinding"), TargetBQ96Q32, GoalHighGrinding, [5]int{32, 580705, 37, 6, 8}, [5]int{41, 668020, 44, 6, 8}, [4]int{11, 9, 17, 16}, [4]int{4, 9, 17, 17}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-96-size"), TargetBQ96Q96, GoalSize, [5]int{32, 528138, 44, 10, 13}, [5]int{54, 836353, 60, 10, 13}, [4]int{0, 0, 1, 13}, [4]int{13, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-96-balanced"), TargetBQ96Q96, GoalBalanced, [5]int{32, 151634, 41, 10, 15}, [5]int{54, 238042, 55, 10, 15}, [4]int{0, 0, 1, 13}, [4]int{13, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq96-96-speed"), TargetBQ96Q96, GoalSpeed, [5]int{32, 27868, 37, 10, 19}, [5]int{61, 47858, 53, 10, 19}, [4]int{0, 0, 1, 13}, [4]int{0, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("wf128-size"), TargetWF128, GoalSize, [5]int{32, 752712, 38, 7, 8}, [5]int{41, 944259, 45, 7, 8}, [4]int{6, 0, 0, 13}, [4]int{9, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("wf128-balanced"), TargetWF128, GoalBalanced, [5]int{32, 105392, 33, 7, 10}, [5]int{41, 315498, 42, 7, 9}, [4]int{12, 0, 0, 13}, [4]int{2, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("wf128-speed"), TargetWF128, GoalSpeed, [5]int{32, 19368, 30, 7, 13}, [5]int{41, 64402, 38, 7, 11}, [4]int{0, 0, 0, 11}, [4]int{0, 0, 0, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("wf128-high-grinding"), TargetWF128, GoalHighGrinding, [5]int{32, 580421, 37, 6, 8}, [5]int{41, 667693, 44, 6, 8}, [4]int{11, 9, 17, 16}, [4]int{4, 9, 17, 17}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-64-size"), TargetBQ128Q64, GoalSize, [5]int{32, 528138, 44, 10, 13}, [5]int{54, 836353, 60, 10, 13}, [4]int{0, 0, 1, 13}, [4]int{13, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-64-balanced"), TargetBQ128Q64, GoalBalanced, [5]int{32, 151634, 41, 10, 15}, [5]int{54, 238042, 55, 10, 15}, [4]int{0, 0, 1, 13}, [4]int{13, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-64-speed"), TargetBQ128Q64, GoalSpeed, [5]int{32, 39592, 38, 10, 18}, [5]int{55, 62380, 51, 10, 18}, [4]int{0, 0, 1, 13}, [4]int{0, 0, 1, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-128-size"), TargetBQ128Q128, GoalSize, [5]int{32, 797666, 51, 13, 17}, [5]int{54, 721737, 66, 13, 18}, [4]int{5, 0, 5, 13}, [4]int{9, 0, 5, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-128-balanced"), TargetBQ128Q128, GoalBalanced, [5]int{32, 287716, 49, 13, 19}, [5]int{54, 287465, 63, 13, 20}, [4]int{0, 0, 5, 13}, [4]int{0, 0, 5, 13}, IntGenISISShortnessEncoding5},
		{ProfileID("bq128-128-speed"), TargetBQ128Q128, GoalSpeed, [5]int{49, 71127, 55, 13, 24}, [5]int{70, 53492, 64, 13, 26}, [4]int{0, 0, 5, 11}, [4]int{0, 0, 5, 13}, IntGenISISShortnessEncoding5},
	}
	got := Profiles()
	if len(got) != len(want) {
		t.Fatalf("profiles=%d want %d", len(got), len(want))
	}
	digests := make(map[string]ProfileID, len(got))
	wantMaxima := map[ProfileID]ProfileSizeMaxima{
		ProfileID("bq96-32-size"):          {16856, 33923, 33956},
		ProfileID("bq96-32-balanced"):      {17350, 35024, 35057},
		ProfileID("bq96-32-speed"):         {18535, 36611, 36644},
		ProfileID("bq96-32-high-grinding"): {15438, 31189, 31222},
		ProfileID("bq96-96-size"):          {28984, 54124, 54157},
		ProfileID("bq96-96-balanced"):      {29870, 55923, 55956},
		ProfileID("bq96-96-speed"):         {31806, 59762, 59795},
		ProfileID("wf128-size"):            {18331, 35431, 35472},
		ProfileID("wf128-balanced"):        {18836, 36543, 36584},
		ProfileID("wf128-speed"):           {20054, 38949, 38990},
		ProfileID("wf128-high-grinding"):   {16880, 32653, 32694},
		ProfileID("bq128-64-size"):         {28188, 53292, 53333},
		ProfileID("bq128-64-balanced"):     {29074, 55083, 55124},
		ProfileID("bq128-64-speed"):        {30568, 58365, 58406},
		ProfileID("bq128-128-size"):        {42633, 76190, 76231},
		ProfileID("bq128-128-balanced"):    {43911, 78556, 78597},
		ProfileID("bq128-128-speed"):       {46728, 84058, 84099},
	}
	wantDigests := map[ProfileID]string{
		ProfileID("bq96-32-size"):          "4da7176ffe1628774741a7d58b0fb326616f0072ff89c5c91e4e1b4b4a5e6b25",
		ProfileID("bq96-32-balanced"):      "3c2525907556c18edd8e2daaad41294d710827f9de2e39839a338583bcb8eab9",
		ProfileID("bq96-32-speed"):         "d833937082d96e1cbbc7885f7f675ae8f48effdd00e69b927e252ec7c6b94b22",
		ProfileID("bq96-32-high-grinding"): "d2cc53dd4c31772e2805a625832c5db4cb3498e2f2cfed2cae1f3cfff0b0fc8a",
		ProfileID("bq96-96-size"):          "b449ff81bb363b5701fafb895615c9c2e1d34b74c85ffb22dbe4a5a3f782888d",
		ProfileID("bq96-96-balanced"):      "a1cd2631c373cac1c4f067baab6c27489fbad4bab84b3b1d3505704dfa0e7021",
		ProfileID("bq96-96-speed"):         "ca0359075cb694bc2e7ad113cc726549e8b7fd1d097bcc85760f68f3ce1e3c46",
		ProfileID("wf128-size"):            "079ec603295fa97346d05dc089df71921e03c117f30ba875139d5320e269c14a",
		ProfileID("wf128-balanced"):        "8818d6eefb9eed1bfbc398f41d4f4848655c1935ae93c2177d14f3bb1e5ea180",
		ProfileID("wf128-speed"):           "cd898781c6ca63e27f407bf1e0eece57fa6c9b309869880a263e455ecbf09d0b",
		ProfileID("wf128-high-grinding"):   "28ec7b651060f5942a94a4806c1c92b21974dcedd47445790993259b4715e415",
		ProfileID("bq128-64-size"):         "e1a7a3f85eaf089e523695d432c60a7c3750e3a414108c8444dac91abfb19e26",
		ProfileID("bq128-64-balanced"):     "0897f916e6531301dde5259f796d46de26014e9e545d7412b185f00532c4314c",
		ProfileID("bq128-64-speed"):        "ae83f6673fca2f8bb4efbb67d8e52606009f5365968aa225d622ff533dd00610",
		ProfileID("bq128-128-size"):        "1b4a84068c052e051ce693e42893e92cc0113fb2774b5a666a97d5f3bf170275",
		ProfileID("bq128-128-balanced"):    "843e0d7d1e14fc0bbf615970a1ae37e5e328d2ad4401cc4603b7fd9497c2f174",
		ProfileID("bq128-128-speed"):       "264a654f0ce172d47c73772624c8498d1851a243ef89ad052faadad1d5372b1f",
	}
	for i, expected := range want {
		profile := got[i]
		if profile.ID != expected.id || profile.Target != expected.target || profile.Goal != expected.goal {
			t.Fatalf("profile %d identity=%q/%q/%q want %q/%q/%q", i, profile.ID, profile.Target, profile.Goal, expected.id, expected.target, expected.goal)
		}
		phase := func(p PhaseParameters) [5]int { return [5]int{p.LVCSNCols, p.NLeaves, p.Eta, p.Theta, p.Ell} }
		if phase(profile.Issuance) != expected.issuance || phase(profile.Showing) != expected.showing ||
			profile.Issuance.Kappa != expected.iKappa || profile.Showing.Kappa != expected.sKappa ||
			profile.Showing.SigShortnessEncoding != expected.encoding {
			t.Fatalf("profile %q geometry changed: issuance=%v/%v showing=%v/%v encoding=%q", profile.ID, phase(profile.Issuance), profile.Issuance.Kappa, phase(profile.Showing), profile.Showing.Kappa, profile.Showing.SigShortnessEncoding)
		}
		if err := ValidateProfile(profile); err != nil {
			t.Fatalf("profile %q invalid: %v", profile.ID, err)
		}
		if profile.NTRUBeta != IntGenISISNTRUBeta {
			t.Fatalf("profile %q NTRU beta=%d want %d", profile.ID, profile.NTRUBeta, IntGenISISNTRUBeta)
		}
		if profile.SizeMaxima != wantMaxima[profile.ID] {
			t.Fatalf("profile %q wire maxima=%+v want %+v", profile.ID, profile.SizeMaxima, wantMaxima[profile.ID])
		}
		digest, err := ProfileManifestDigest(profile)
		if err != nil {
			t.Fatalf("profile %q manifest digest: %v", profile.ID, err)
		}
		if digest != wantDigests[profile.ID] {
			t.Fatalf("profile %q manifest digest=%s want %s", profile.ID, digest, wantDigests[profile.ID])
		}
		if prior, duplicate := digests[digest]; duplicate {
			t.Fatalf("profiles %q and %q share manifest digest", prior, profile.ID)
		}
		digests[digest] = profile.ID
		if lookedUp, ok := LookupProfile(profile.ID); !ok || lookedUp.ID != profile.ID {
			t.Fatalf("profile %q does not round-trip through sole ID lookup", profile.ID)
		}
	}
	got[0].ID = "mutated"
	if fresh := Profiles(); fresh[0].ID != ProfileID("bq96-32-size") {
		t.Fatal("Profiles exposed catalog backing storage")
	}
	goalCounts := make(map[OptimizationGoal]int, 4)
	for _, profile := range Profiles() {
		goalCounts[profile.Goal]++
	}
	for _, goal := range []OptimizationGoal{GoalSize, GoalBalanced, GoalSpeed} {
		if got := goalCounts[goal]; got != 5 {
			t.Fatalf("goal %q profiles=%d want 5", goal, got)
		}
	}
	if got := goalCounts[GoalHighGrinding]; got != 2 {
		t.Fatalf("goal %q profiles=%d want 2", GoalHighGrinding, got)
	}
}

func TestProfileManifestUsesOnlyRetainedSemanticIdentity(t *testing.T) {
	chdirForCredentialTest(t)
	profile, _ := LookupProfile(ProfileID("bq128-128-balanced"))
	canonical, err := profileManifestCanonicalBytes(profile)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &object); err != nil {
		t.Fatal(err)
	}
	if string(object["schema"]) != `"`+protocolid.ManifestSchema+`"` {
		t.Fatalf("unexpected manifest identity: %s", canonical)
	}
	requiredFields := []string{
		"schema", "id", "target", "goal", "primitive_profile_id",
		"security_mode", "core_bits_required", "correctness_lambda_bits", "claim_scope", "prf_profile",
		"prf_params_digest", "prf_params", "field_profile_id", "field_profile_digest",
		"field_profile", "target_theorem_bits", "soundness_gate", "ntru_beta",
		"max_nleaves", "issuance", "showing", "threat_model", "rate_limit_policy",
		"codec_policy", "relation_id", "layout_id",
	}
	if len(object) != len(requiredFields) {
		t.Fatalf("manifest field count=%d want %d", len(object), len(requiredFields))
	}
	for _, required := range requiredFields {
		if _, ok := object[required]; !ok {
			t.Fatalf("manifest omits required closed policy %q", required)
		}
	}
}

func TestProfileManifestExcludesPRFLocator(t *testing.T) {
	chdirForCredentialTest(t)
	profile, ok := LookupProfile(ProfileID("bq128-64-balanced"))
	if !ok {
		t.Fatal("missing profile")
	}
	want, err := ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	profile.PRFParamsPath = "relocated/" + profile.PRFParamsPath
	profile.Issuance.PRFParamsPath = profile.PRFParamsPath
	profile.Showing.PRFParamsPath = profile.PRFParamsPath
	if err := ValidateProfile(profile); err != nil {
		t.Fatal(err)
	}
	got, err := ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("PRF locator relocation changed manifest digest: got %s want %s", got, want)
	}
}

func TestSecurityPoliciesPreserveLockedWidths(t *testing.T) {
	want := map[SecurityTarget]struct {
		mode                         SecurityMode
		target, core, query          float64
		hash, tape, fs, salt, tagLen int
		lambda                       int
		bounded                      bool
	}{
		TargetBQ96Q32:   {SecurityModeResidualAtBudget, 96, 96, 32, 168, 136, 168, 160, 10, 96, true},
		TargetBQ96Q96:   {SecurityModeResidualAtBudget, 96, 96, 96, 296, 200, 296, 160, 10, 96, true},
		TargetWF128:     {SecurityModeQueryWorkFactor, 128, 128, 0, 256, 136, 256, 256, 13, 128, false},
		TargetBQ128Q64:  {SecurityModeResidualAtBudget, 128, 128, 64, 264, 200, 264, 192, 13, 128, true},
		TargetBQ128Q128: {SecurityModeResidualAtBudget, 128, 128, 128, 392, 264, 392, 192, 13, 128, true},
	}
	for target, expected := range want {
		got, ok := lookupSecurityPolicy(target)
		if !ok {
			t.Fatalf("missing security target %q", target)
		}
		if got.Mode != expected.mode || got.TargetBits != expected.target || got.CoreBitsRequired != expected.core ||
			got.AggregateROQueryCapLog2 != expected.query || got.AggregateROQueryCapLog2Set != expected.bounded ||
			got.MinDECSHashBits != expected.hash || got.MinDECSTapeBits != expected.tape || got.MinFSCollisionBits != expected.fs ||
			got.MinFSOutputBits != expected.fs || got.MinSaltBits != expected.salt || got.MinPRFTagElements != expected.tagLen ||
			got.CorrectnessLambdaBits != expected.lambda {
			t.Fatalf("security target %q changed: %+v", target, got)
		}
	}
}

func TestPRFCorrectnessSpacesUseExactCardinality(t *testing.T) {
	if got := packedFq20Len(10); got != 25 {
		t.Fatalf("packed tag-10 bytes=%d want 25", got)
	}
	if got := packedFq20Len(13); got != 33 {
		t.Fatalf("packed tag-13 bytes=%d want 33", got)
	}
	tests := []struct {
		name                  string
		lambda, oneLess, want int
	}{
		{name: "lambda96", lambda: 96, oneLess: 9, want: 10},
		{name: "lambda128", lambda: 128, oneLess: 12, want: 13},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if tagSpaceMeetsCorrectness(IntGenISISSharedModulusQ, test.oneLess, test.lambda) {
				t.Fatalf("q^%d unexpectedly meets 2^(2*%d)", test.oneLess, test.lambda)
			}
			if !tagSpaceMeetsCorrectness(IntGenISISSharedModulusQ, test.want, test.lambda) {
				t.Fatalf("q^%d does not meet 2^(2*%d)", test.want, test.lambda)
			}
			minimum, err := minimalCorrectnessTagElements(IntGenISISSharedModulusQ, test.lambda)
			if err != nil {
				t.Fatal(err)
			}
			if minimum != test.want {
				t.Fatalf("minimum tag elements=%d want %d", minimum, test.want)
			}
		})
	}

	if !powerSpaceMeetsBits(IntGenISISPRFTritBase, IntGenISISPRFKeyTritLen, 128) {
		t.Fatal("3^96 must meet the 128-bit PRF key-space requirement")
	}
	if powerSpaceMeetsBits(IntGenISISPRFTritBase, IntGenISISPRFKeyTritLen, 153) {
		t.Fatal("3^96 unexpectedly reaches 153 bits")
	}
	for _, invalid := range []struct {
		q, elements, lambda int
	}{
		{0, 10, 96},
		{1, 10, 96},
		{IntGenISISSharedModulusQ, 0, 96},
		{IntGenISISSharedModulusQ, 10, 0},
		{IntGenISISSharedModulusQ, 10, maxCorrectnessLambdaBits + 1},
	} {
		if tagSpaceMeetsCorrectness(invalid.q, invalid.elements, invalid.lambda) {
			t.Fatalf("invalid tag-space input accepted: %+v", invalid)
		}
	}
}

func TestRetainedPRFTagWidthIsMinimal(t *testing.T) {
	chdirForCredentialTest(t)
	for _, profile := range Profiles() {
		tagElements, ok := IntGenISISPRFProfileTagElements(profile.PRFProfile)
		if !ok {
			t.Fatalf("profile %q has unknown PRF profile %q", profile.ID, profile.PRFProfile)
		}
		minimum, err := minimalCorrectnessTagElements(IntGenISISSharedModulusQ, profile.CorrectnessLambdaBits)
		if err != nil {
			t.Fatal(err)
		}
		if tagElements != minimum {
			t.Fatalf("profile %q tag elements=%d want minimum %d", profile.ID, tagElements, minimum)
		}
		if tagElements > 1 && tagSpaceMeetsCorrectness(IntGenISISSharedModulusQ, tagElements-1, profile.CorrectnessLambdaBits) {
			t.Fatalf("profile %q has a nonminimal tag width", profile.ID)
		}

		mutated := profile
		mutated.CorrectnessLambdaBits++
		if err := ValidateProfile(mutated); err == nil {
			t.Fatalf("profile %q accepted a mutated correctness lambda", profile.ID)
		}
	}
}
