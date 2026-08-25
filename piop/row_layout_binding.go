package piop

// canonicalRowLayoutBinding is the transcript-bound rowLayout projection.
//
// Keep this structure explicit: its field names, order, and types are part of
// the Fiat--Shamir statement. Runtime-only rowLayout fields may be removed in
// later cleanup without silently changing this canonical identity surface.
type canonicalRowLayoutBinding struct {
	RingDegree int
	SigCount   int
	MsgCount   int
	RndCount   int

	IntGenISISPreSign *intGenISISPreSignRowLayout
	IntGenISISShowing *intGenISISShowingRowLayout

	HasExplicitBaseIdx     bool
	X0Len                  int
	IdxMu                  int
	IdxM1                  int
	IdxM2                  int
	IdxRU0                 int
	IdxRU1                 int
	IdxR                   int
	IdxR0                  int
	IdxR1                  int
	IdxK0                  int
	IdxK1                  int
	IdxZ                   int
	IdxMSigmaR1            int
	IdxR0R1                int
	IdxMSigmaR1Alias       int
	IdxR0R1Alias           int
	IdxCarrierM            int
	CarrierMuBlockRows     []int
	AliasMuBlockRows       []int
	MuCarrierPackWidth     int
	MuVirtualBlockCount    int
	IdxCarrierPreRU        int
	IdxCarrierRU1          int
	IdxCarrierPreR         int
	IdxCarrierCtr          int
	IdxCarrierR1           int
	IdxCarrierK            int
	IdxCarrierK1           int
	CarrierRU0Rows         []int
	CarrierR0Rows          []int
	CarrierK0Rows          []int
	AliasRU0Rows           []int
	AliasR0Rows            []int
	AliasK0Rows            []int
	IdxTSource             int
	IdxSigHatBase          int
	SigHatExtraBase        int
	IdxTHatBase            int
	ReplayTHatRows         []int
	ReplayTHatCount        int
	ReplayBlockCount       int
	IdxMHatSigma           int
	ReplayMHatSigmaRows    []int
	IdxMHat1               int
	IdxMHat2               int
	IdxRHat0               int
	ReplayRHat0Rows        []int
	IdxR0B2Hat             int
	ReplayR0B2HatRows      []int
	IdxTargetMR0Hat        int
	ReplayTargetMR0HatRows []int
	IdxRHat1               int
	ReplayRHat1Rows        []int
	IdxZHat                int
	ReplayZHatRows         []int
	IdxMSigmaR1Hat         int
	ReplayMSigmaR1HatRows  []int
	IdxR0R1Hat             int
	ReplayR0R1HatRows      []int
	ChainBase              int
	ChainRowsPerSig        int
	PackedSigChainBase     int

	PackedSigChainGroupCount       int
	PackedSigChainGroupSize        int
	PackedSigChainRowsPerGroup     int
	PackedSigChainBlockWidth       int
	PackedSigChainEffectiveBlocks  int
	PackedSigChainSourceBlockWidth int
	PairLookupExtractBase          int
	PairLookupExtractGroupCount    int
	PairLookupExtractRowsPerLane   int
	PairLookupRangeLoWidth         int
	PairLookupRangeHiWidth         int
	PairLookupBase                 int
	CoeffLookupBase                int
	CoeffLookupRowCount            int
	CoeffLookupComponents          int
	CoeffLookupBlocks              int
	CoeffLookupBlockWidth          int
	CoeffLookupBeta                int
	CoeffLookupTableSize           int
	SigSignedChain                 bool
	MsgChainBase                   int
	RndChainBase                   int
	X1ChainBase                    int
	MsgRangeBase                   int
	RndRangeBase                   int
	X1RangeBase                    int
	NonSigBoundRowsPer             int
	SigPrimaryLimbRows             int
	ScalarBundleRows               int
	SigBoundSliceRows              int
	PostSignScalarProjectionRows   int
	PostSignScalarCertificateRows  int
	SigBlocks                      int
	SigUCount                      int
	SigCoeffBase                   int
	NonSigBlocks                   int
	MsgCompCount                   int
	MsgExtraNTTBase                int
	MsgCoeffBase                   int
	RndCompCount                   int
	RndExtraNTTBase                int
	RndCoeffBase                   int
	X1CompCount                    int
	X1ExtraNTTBase                 int
	X1CoeffBase                    int
}

func rowLayoutBinding(layout rowLayout) canonicalRowLayoutBinding {
	// Runtime layout state is intentionally smaller than the transcript
	// projection. Fields not assigned here are canonical zero values.
	return canonicalRowLayoutBinding{
		RingDegree:         layout.RingDegree,
		SigCount:           layout.SigCount,
		IntGenISISPreSign:  layout.IntGenISISPreSign,
		IntGenISISShowing:  layout.IntGenISISShowing,
		HasExplicitBaseIdx: layout.HasExplicitBaseIdx,
		X0Len:              layout.X0Len,
	}
}
