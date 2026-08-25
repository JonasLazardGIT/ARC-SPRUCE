package credential

import (
	"fmt"
	"sync"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

type targetPolicy struct {
	Target          SecurityTarget
	Security        securityPolicy
	TheoremBits     float64
	PRFProfile      string
	PRFParamsPath   string
	PRFParamsDigest string
}

type phaseGeometry struct {
	LVCSNCols int
	NLeaves   int
	Eta       int
	Theta     int
	Ell       int
	Kappa     [4]int
}

type profileGeometry struct {
	Issuance                 phaseGeometry
	Showing                  phaseGeometry
	ShowingShortnessEncoding SigShortnessEncoding
	SizeMaxima               ProfileSizeMaxima
}

type retainedProfile struct {
	ID       ProfileID
	Goal     OptimizationGoal
	Geometry profileGeometry
}

type retainedTarget struct {
	Policy   targetPolicy
	Profiles []retainedProfile
}

func phase(cols, leaves, eta, theta, ell int, kappa [4]int) phaseGeometry {
	return phaseGeometry{LVCSNCols: cols, NLeaves: leaves, Eta: eta, Theta: theta, Ell: ell, Kappa: kappa}
}

func geometry(issuance, showing phaseGeometry, maxima ProfileSizeMaxima) profileGeometry {
	return profileGeometry{
		Issuance: issuance, Showing: showing,
		ShowingShortnessEncoding: IntGenISISShortnessEncoding5,
		SizeMaxima:               maxima,
	}
}

// retainedCatalog is the sole runtime source for retained profile IDs, order,
// security policy, optimization goal, geometry, and deterministic maxima.
var retainedCatalog = [...]retainedTarget{
	{
		Policy: targetPolicy{
			Target: TargetBQ96Q32, TheoremBits: 128.00564656314114,
			PRFProfile: IntGenISISPRFProfileTag10, PRFParamsPath: IntGenISISPRFParamsTag10, PRFParamsDigest: IntGenISISPRFParamsTag10Digest,
			Security: securityPolicy{Label: string(TargetBQ96Q32), Mode: SecurityModeResidualAtBudget, ROM: ROMModelCROM,
				TargetBits: 96, CoreBitsRequired: 96, CorrectnessLambdaBits: 96, ROQueryCapScope: ROQueryCapAggregateComposedGame,
				AggregateROQueryCapLog2: 32, AggregateROQueryCapLog2Set: true,
				MinDECSHashBits: 168, MinDECSTapeBits: 136, MinFSCollisionBits: 168, MinFSOutputBits: 168, MinSaltBits: 160,
				MinPRFTagElements: 10, KeyTrits: IntGenISISPRFKeyTritLen, PackedKeyCoords: IntGenISISPRFPoseidonKeyLen},
		},
		Profiles: []retainedProfile{
			{"bq96-32-size", GoalSize, geometry(phase(32, 753080, 38, 7, 8, [4]int{6, 0, 0, 13}), phase(41, 944721, 45, 7, 8, [4]int{9, 0, 0, 13}), ProfileSizeMaxima{16856, 33923, 33956})},
			{"bq96-32-balanced", GoalBalanced, geometry(phase(32, 105433, 33, 7, 10, [4]int{12, 0, 0, 13}), phase(41, 315635, 42, 7, 9, [4]int{2, 0, 0, 13}), ProfileSizeMaxima{17350, 35024, 35057})},
			{"bq96-32-speed", GoalSpeed, geometry(phase(32, 19373, 30, 7, 13, [4]int{0, 0, 0, 11}), phase(49, 75677, 42, 7, 11, [4]int{1, 0, 0, 13}), ProfileSizeMaxima{18535, 36611, 36644})},
			{"bq96-32-high-grinding", GoalHighGrinding, geometry(phase(32, 580705, 37, 6, 8, [4]int{11, 9, 17, 16}), phase(41, 668020, 44, 6, 8, [4]int{4, 9, 17, 17}), ProfileSizeMaxima{15438, 31189, 31222})},
		},
	},
	{
		Policy: targetPolicy{
			Target: TargetBQ96Q96, TheoremBits: 192.00564656314114,
			PRFProfile: IntGenISISPRFProfileTag10, PRFParamsPath: IntGenISISPRFParamsTag10, PRFParamsDigest: IntGenISISPRFParamsTag10Digest,
			Security: securityPolicy{Label: string(TargetBQ96Q96), Mode: SecurityModeResidualAtBudget, ROM: ROMModelCROM,
				TargetBits: 96, CoreBitsRequired: 96, CorrectnessLambdaBits: 96, ROQueryCapScope: ROQueryCapAggregateComposedGame,
				AggregateROQueryCapLog2: 96, AggregateROQueryCapLog2Set: true,
				MinDECSHashBits: 296, MinDECSTapeBits: 200, MinFSCollisionBits: 296, MinFSOutputBits: 296, MinSaltBits: 160,
				MinPRFTagElements: 10, KeyTrits: IntGenISISPRFKeyTritLen, PackedKeyCoords: IntGenISISPRFPoseidonKeyLen},
		},
		Profiles: []retainedProfile{
			{"bq96-96-size", GoalSize, geometry(phase(32, 528138, 44, 10, 13, [4]int{0, 0, 1, 13}), phase(54, 836353, 60, 10, 13, [4]int{13, 0, 1, 13}), ProfileSizeMaxima{28984, 54124, 54157})},
			{"bq96-96-balanced", GoalBalanced, geometry(phase(32, 151634, 41, 10, 15, [4]int{0, 0, 1, 13}), phase(54, 238042, 55, 10, 15, [4]int{13, 0, 1, 13}), ProfileSizeMaxima{29870, 55923, 55956})},
			{"bq96-96-speed", GoalSpeed, geometry(phase(32, 27868, 37, 10, 19, [4]int{0, 0, 1, 13}), phase(61, 47858, 53, 10, 19, [4]int{0, 0, 1, 13}), ProfileSizeMaxima{31806, 59762, 59795})},
		},
	},
	{
		Policy: targetPolicy{
			Target: TargetWF128, TheoremBits: 128,
			PRFProfile: IntGenISISPRFProfileTag13, PRFParamsPath: IntGenISISPRFParamsTag13, PRFParamsDigest: IntGenISISPRFParamsTag13Digest,
			Security: securityPolicy{Label: string(TargetWF128), Mode: SecurityModeQueryWorkFactor, ROM: ROMModelCROM,
				TargetBits: 128, CoreBitsRequired: 128, CorrectnessLambdaBits: 128, ROQueryCapScope: ROQueryCapAggregateComposedGame,
				MinDECSHashBits: 256, MinDECSTapeBits: 136, MinFSCollisionBits: 256, MinFSOutputBits: 256, MinSaltBits: 256,
				MinPRFTagElements: 13, KeyTrits: IntGenISISPRFKeyTritLen, PackedKeyCoords: IntGenISISPRFPoseidonKeyLen},
		},
		Profiles: []retainedProfile{
			{"wf128-size", GoalSize, geometry(phase(32, 752712, 38, 7, 8, [4]int{6, 0, 0, 13}), phase(41, 944259, 45, 7, 8, [4]int{9, 0, 0, 13}), ProfileSizeMaxima{18331, 35431, 35472})},
			{"wf128-balanced", GoalBalanced, geometry(phase(32, 105392, 33, 7, 10, [4]int{12, 0, 0, 13}), phase(41, 315498, 42, 7, 9, [4]int{2, 0, 0, 13}), ProfileSizeMaxima{18836, 36543, 36584})},
			{"wf128-speed", GoalSpeed, geometry(phase(32, 19368, 30, 7, 13, [4]int{0, 0, 0, 11}), phase(41, 64402, 38, 7, 11, [4]int{0, 0, 0, 13}), ProfileSizeMaxima{20054, 38949, 38990})},
			{"wf128-high-grinding", GoalHighGrinding, geometry(phase(32, 580421, 37, 6, 8, [4]int{11, 9, 17, 16}), phase(41, 667693, 44, 6, 8, [4]int{4, 9, 17, 17}), ProfileSizeMaxima{16880, 32653, 32694})},
		},
	},
	{
		Policy: targetPolicy{
			Target: TargetBQ128Q64, TheoremBits: 192.00564656314114,
			PRFProfile: IntGenISISPRFProfileTag13, PRFParamsPath: IntGenISISPRFParamsTag13, PRFParamsDigest: IntGenISISPRFParamsTag13Digest,
			Security: securityPolicy{Label: string(TargetBQ128Q64), Mode: SecurityModeResidualAtBudget, ROM: ROMModelCROM,
				TargetBits: 128, CoreBitsRequired: 128, CorrectnessLambdaBits: 128, ROQueryCapScope: ROQueryCapAggregateComposedGame,
				AggregateROQueryCapLog2: 64, AggregateROQueryCapLog2Set: true,
				MinDECSHashBits: 264, MinDECSTapeBits: 200, MinFSCollisionBits: 264, MinFSOutputBits: 264, MinSaltBits: 192,
				MinPRFTagElements: 13, KeyTrits: IntGenISISPRFKeyTritLen, PackedKeyCoords: IntGenISISPRFPoseidonKeyLen},
		},
		Profiles: []retainedProfile{
			{"bq128-64-size", GoalSize, geometry(phase(32, 528138, 44, 10, 13, [4]int{0, 0, 1, 13}), phase(54, 836353, 60, 10, 13, [4]int{13, 0, 1, 13}), ProfileSizeMaxima{28188, 53292, 53333})},
			{"bq128-64-balanced", GoalBalanced, geometry(phase(32, 151634, 41, 10, 15, [4]int{0, 0, 1, 13}), phase(54, 238042, 55, 10, 15, [4]int{13, 0, 1, 13}), ProfileSizeMaxima{29074, 55083, 55124})},
			{"bq128-64-speed", GoalSpeed, geometry(phase(32, 39592, 38, 10, 18, [4]int{0, 0, 1, 13}), phase(55, 62380, 51, 10, 18, [4]int{0, 0, 1, 13}), ProfileSizeMaxima{30568, 58365, 58406})},
		},
	},
	{
		Policy: targetPolicy{
			Target: TargetBQ128Q128, TheoremBits: 256.00564656314117,
			PRFProfile: IntGenISISPRFProfileTag13, PRFParamsPath: IntGenISISPRFParamsTag13, PRFParamsDigest: IntGenISISPRFParamsTag13Digest,
			Security: securityPolicy{Label: string(TargetBQ128Q128), Mode: SecurityModeResidualAtBudget, ROM: ROMModelCROM,
				TargetBits: 128, CoreBitsRequired: 128, CorrectnessLambdaBits: 128, ROQueryCapScope: ROQueryCapAggregateComposedGame,
				AggregateROQueryCapLog2: 128, AggregateROQueryCapLog2Set: true,
				MinDECSHashBits: 392, MinDECSTapeBits: 264, MinFSCollisionBits: 392, MinFSOutputBits: 392, MinSaltBits: 192,
				MinPRFTagElements: 13, KeyTrits: IntGenISISPRFKeyTritLen, PackedKeyCoords: IntGenISISPRFPoseidonKeyLen},
		},
		Profiles: []retainedProfile{
			{"bq128-128-size", GoalSize, geometry(phase(32, 797666, 51, 13, 17, [4]int{5, 0, 5, 13}), phase(54, 721737, 66, 13, 18, [4]int{9, 0, 5, 13}), ProfileSizeMaxima{42633, 76190, 76231})},
			{"bq128-128-balanced", GoalBalanced, geometry(phase(32, 287716, 49, 13, 19, [4]int{0, 0, 5, 13}), phase(54, 287465, 63, 13, 20, [4]int{0, 0, 5, 13}), ProfileSizeMaxima{43911, 78556, 78597})},
			{"bq128-128-speed", GoalSpeed, geometry(phase(49, 71127, 55, 13, 24, [4]int{0, 0, 5, 11}), phase(70, 53492, 64, 13, 26, [4]int{0, 0, 5, 13}), ProfileSizeMaxima{46728, 84058, 84099})},
		},
	},
}

var (
	profileCatalogOnce sync.Once
	profileCatalog     []Profile
	profileByID        map[ProfileID]Profile
)

func Profiles() []Profile {
	ensureProfileCatalog()
	return append([]Profile(nil), profileCatalog...)
}

func LookupProfile(id ProfileID) (Profile, bool) {
	ensureProfileCatalog()
	profile, ok := profileByID[id]
	return profile, ok
}

func lookupSecurityPolicy(target SecurityTarget) (securityPolicy, bool) {
	for _, retained := range retainedCatalog {
		if retained.Policy.Target == target {
			return retained.Policy.Security, true
		}
	}
	return securityPolicy{}, false
}

func ensureProfileCatalog() {
	profileCatalogOnce.Do(func() {
		profileByID = make(map[ProfileID]Profile, 17)
		for _, retained := range retainedCatalog {
			policy := retained.Policy
			if err := validateSecurityPolicy(policy.Security); err != nil {
				panic(fmt.Sprintf("invalid security policy %s: %v", policy.Target, err))
			}
			for _, definition := range retained.Profiles {
				profile := assembleProfile(policy, definition.ID, definition.Goal, definition.Geometry)
				if err := ValidateProfile(profile); err != nil {
					panic(fmt.Sprintf("invalid retained profile %s: %v", profile.ID, err))
				}
				_ = mustProfileManifestDigest(profile)
				if _, exists := profileByID[profile.ID]; exists {
					panic("duplicate retained profile " + string(profile.ID))
				}
				profileCatalog = append(profileCatalog, profile)
				profileByID[profile.ID] = profile
			}
		}
		if len(profileCatalog) != 17 {
			panic(fmt.Sprintf("retained profile catalog contains %d profiles, want 17", len(profileCatalog)))
		}
	})
}

func assembleProfile(policy targetPolicy, id ProfileID, goal OptimizationGoal, geometry profileGeometry) Profile {
	issuance := phaseParametersFor(policy, id, geometry.Issuance, false, "")
	showing := phaseParametersFor(policy, id, geometry.Showing, true, geometry.ShowingShortnessEncoding)
	field, ok := kf.LookupSmallWoodFieldProfile(IntGenISISSharedModulusQ, showing.Theta)
	if !ok || issuance.Theta != showing.Theta {
		panic(fmt.Sprintf("missing field profile for %s theta=%d", id, showing.Theta))
	}
	fieldDigest, err := field.DigestHex(32)
	if err != nil {
		panic(err)
	}
	profile := Profile{
		ID: id, Target: policy.Target, Goal: goal,
		ClaimScope:         ClaimProofOnly,
		PrimitiveProfileID: IntGenISISPrimitiveTernary1024, SecurityMode: string(policy.Security.Mode), CoreBitsRequired: policy.Security.CoreBitsRequired,
		CorrectnessLambdaBits: policy.Security.CorrectnessLambdaBits,
		CompleteSystemClaim:   false, PRFProfile: policy.PRFProfile, PRFParamsPath: policy.PRFParamsPath,
		PRFParamsDigest: policy.PRFParamsDigest, TargetTheoremBits: policy.TheoremBits, SoundnessGate: IntGenISISSecurityGate,
		NTRUBeta:   IntGenISISNTRUBeta,
		MaxNLeaves: maxProfileInt(issuance.NLeaves, showing.NLeaves), Issuance: issuance, Showing: showing,
		RateLimitPolicy: intGenISISRateLimitPolicy(), CodecPolicy: intGenISISCodecPolicy(),
		RelationID: IntGenISISRelationID, LayoutID: IntGenISISLayoutID,
		FieldProfileID: field.ID, FieldProfileDigest: fieldDigest,
		SizeMaxima: geometry.SizeMaxima,
	}
	profile.ThreatModel = profileThreatModel(policy.Security)
	return profile
}

func phaseParametersFor(policy targetPolicy, id ProfileID, geometry phaseGeometry, showing bool, encoding SigShortnessEncoding) PhaseParameters {
	parameters := PhaseParameters{
		ProfileID: id, NCols: 32, LVCSNCols: geometry.LVCSNCols, NLeaves: geometry.NLeaves,
		Eta: geometry.Eta, Theta: geometry.Theta, Rho: 1, Ell: geometry.Ell, EllPrime: 1, Kappa: geometry.Kappa,
		DECSCollisionBits: policy.Security.MinDECSHashBits, DECSHashBits: policy.Security.MinDECSHashBits,
		DECSTapeBits: policy.Security.MinDECSTapeBits, FSCollisionBits: policy.Security.MinFSCollisionBits,
		FSOutputBits: policy.Security.MinFSOutputBits, SaltBits: policy.Security.MinSaltBits,
		PRFProfile: policy.PRFProfile, PRFParamsPath: policy.PRFParamsPath, CompressedRows: 1,
		TranscriptMode: IntGenISISTranscriptProtocol, TranscriptOmissionMode: IntGenISISTranscriptOmissionMode,
		FixedTranscriptSize: true, TargetTheoremBits: policy.TheoremBits, SoundnessGate: IntGenISISSecurityGate,
		RelationID: IntGenISISRelationID, LayoutID: IntGenISISLayoutID,
	}
	if policy.Security.AggregateROQueryCapLog2Set {
		parameters.AggregateROQueryCapLog2 = policy.Security.AggregateROQueryCapLog2
		parameters.AggregateROQueryCapLog2Set = true
	}
	if showing {
		parameters.SigShortnessEncoding = encoding
		parameters.ReplayProjection = IntGenISISReplayProjection
	}
	return parameters
}

func profileThreatModel(policy securityPolicy) ThreatModel {
	model := ThreatModel{
		ROM: policy.ROM, SecurityMode: policy.Mode, ROQueryCapScope: ROQueryCapAggregateComposedGame,
		MaxProofsLog2: 32, MaxIssuanceProofsLog2: 31, MaxShowingProofsLog2: 31,
		MaxTagsPerContextLog2: 4, DomainSeparatedContexts: true,
		ProofVolumeScope: ProofVolumeHonestTranscripts, AcceptedIssuance: 1, AcceptedShowing: 1,
	}
	switch policy.Mode {
	case SecurityModeQueryWorkFactor:
		model.TargetWorkFactorBits = policy.TargetBits
	case SecurityModeResidualAtBudget:
		model.TargetResidualBits = policy.TargetBits
		model.AggregateROQueryCapLog2 = policy.AggregateROQueryCapLog2
		model.AggregateROQueryCapLog2Set = true
	}
	return model
}

func maxProfileInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
