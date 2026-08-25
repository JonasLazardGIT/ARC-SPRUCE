package credential

import (
	"fmt"
	"math"
	"math/big"
	"strings"
)

type SecurityMode string

const (
	SecurityModeQueryWorkFactor  SecurityMode = "query_work_factor"
	SecurityModeResidualAtBudget SecurityMode = "residual_at_budget"
)

type ROMModel string

const (
	ROMModelCROM ROMModel = "crom"
	// maxCorrectnessLambdaBits bounds exact-integer validation for
	// caller-supplied profiles. Retained policies use only 96 and 128 bits.
	maxCorrectnessLambdaBits = 4096
)

type securityPolicy struct {
	Label                      string          `json:"label"`
	Mode                       SecurityMode    `json:"mode"`
	ROM                        ROMModel        `json:"rom"`
	TargetBits                 float64         `json:"target_bits"`
	CoreBitsRequired           float64         `json:"core_bits_required"`
	CorrectnessLambdaBits      int             `json:"correctness_lambda_bits"`
	ROQueryCapScope            ROQueryCapScope `json:"ro_query_cap_scope,omitempty"`
	AggregateROQueryCapLog2    float64         `json:"aggregate_ro_query_cap_log2,omitempty"`
	AggregateROQueryCapLog2Set bool            `json:"aggregate_ro_query_cap_log2_set,omitempty"`
	MinDECSHashBits            int             `json:"min_decs_hash_bits,omitempty"`
	MinDECSTapeBits            int             `json:"min_decs_tape_bits,omitempty"`
	MinFSCollisionBits         int             `json:"min_fs_collision_bits,omitempty"`
	MinFSOutputBits            int             `json:"min_fs_output_bits,omitempty"`
	MinSaltBits                int             `json:"min_salt_bits,omitempty"`
	MinPRFTagElements          int             `json:"min_prf_tag_elements,omitempty"`
	KeyTrits                   int             `json:"key_trits,omitempty"`
	PackedKeyCoords            int             `json:"packed_key_coords,omitempty"`
}

func validateSecurityPolicy(profile securityPolicy) error {
	if strings.TrimSpace(profile.Label) == "" || !finitePositive(profile.TargetBits) || !finitePositive(profile.CoreBitsRequired) || profile.CoreBitsRequired < profile.TargetBits || profile.CorrectnessLambdaBits <= 0 {
		return fmt.Errorf("invalid label or target/core bits")
	}
	if profile.ROM != ROMModelCROM {
		return fmt.Errorf("unsupported ROM model %q", profile.ROM)
	}
	switch profile.Mode {
	case SecurityModeQueryWorkFactor:
		if profile.AggregateROQueryCapLog2Set || profile.AggregateROQueryCapLog2 != 0 {
			return fmt.Errorf("work-factor mode must not carry a bounded-query cap")
		}
	case SecurityModeResidualAtBudget:
		if !profile.AggregateROQueryCapLog2Set || profile.ROQueryCapScope != ROQueryCapAggregateComposedGame ||
			profile.AggregateROQueryCapLog2 <= 0 || math.IsNaN(profile.AggregateROQueryCapLog2) || math.IsInf(profile.AggregateROQueryCapLog2, 0) {
			return fmt.Errorf("residual-budget mode requires one finite aggregate complete-game query cap")
		}
	default:
		return fmt.Errorf("unsupported security mode %q", profile.Mode)
	}
	if profile.ROQueryCapScope != ROQueryCapAggregateComposedGame {
		return fmt.Errorf("unsupported security-profile query scope %q", profile.ROQueryCapScope)
	}
	if profile.MinDECSHashBits < 0 || profile.MinDECSTapeBits < 0 || profile.MinFSCollisionBits < 0 || profile.MinFSOutputBits < 0 || profile.MinSaltBits < 0 || profile.MinPRFTagElements <= 0 {
		return fmt.Errorf("invalid minimum security parameters")
	}
	if !tagSpaceMeetsCorrectness(IntGenISISSharedModulusQ, profile.MinPRFTagElements, profile.CorrectnessLambdaBits) {
		return fmt.Errorf("PRF tag space q^%d is smaller than 2^(2*%d)", profile.MinPRFTagElements, profile.CorrectnessLambdaBits)
	}
	minimumTagElements, err := minimalCorrectnessTagElements(IntGenISISSharedModulusQ, profile.CorrectnessLambdaBits)
	if err != nil {
		return fmt.Errorf("derive minimum PRF tag width: %w", err)
	}
	if profile.MinPRFTagElements != minimumTagElements {
		return fmt.Errorf("PRF tag elements=%d want exact field-cardinality minimum %d for lambda=%d", profile.MinPRFTagElements, minimumTagElements, profile.CorrectnessLambdaBits)
	}
	if profile.KeyTrits != IntGenISISPRFKeyTritLen || profile.PackedKeyCoords != IntGenISISPRFPoseidonKeyLen {
		return fmt.Errorf("invalid semantic PRF key shape")
	}
	if !powerSpaceMeetsBits(IntGenISISPRFTritBase, profile.KeyTrits, profile.CorrectnessLambdaBits) {
		return fmt.Errorf("PRF key space %d^%d is smaller than 2^%d", IntGenISISPRFTritBase, profile.KeyTrits, profile.CorrectnessLambdaBits)
	}
	return nil
}

// tagSpaceMeetsCorrectness evaluates q^m >= 2^(2*lambda) exactly. The
// canonical 20-bit field-element encoding is deliberately irrelevant: only
// the q admissible values in each output coordinate count toward |T|.
func tagSpaceMeetsCorrectness(q, tagElements, lambdaBits int) bool {
	if lambdaBits <= 0 || lambdaBits > maxCorrectnessLambdaBits {
		return false
	}
	return powerSpaceMeetsBits(int64(q), tagElements, 2*lambdaBits)
}

func minimalCorrectnessTagElements(q, lambdaBits int) (int, error) {
	if q <= 1 || lambdaBits <= 0 || lambdaBits > maxCorrectnessLambdaBits {
		return 0, fmt.Errorf("invalid q=%d or lambda=%d", q, lambdaBits)
	}
	threshold := new(big.Int).Lsh(big.NewInt(1), uint(2*lambdaBits))
	space := big.NewInt(1)
	base := big.NewInt(int64(q))
	for elements := 1; elements <= 1<<16; elements++ {
		space.Mul(space, base)
		if space.Cmp(threshold) >= 0 {
			return elements, nil
		}
	}
	return 0, fmt.Errorf("minimum tag width exceeds implementation bound")
}

func powerSpaceMeetsBits(base int64, exponent, requiredBits int) bool {
	if base <= 1 || exponent <= 0 || exponent > 1<<16 || requiredBits <= 0 || requiredBits > 2*maxCorrectnessLambdaBits {
		return false
	}
	space := new(big.Int).Exp(big.NewInt(base), big.NewInt(int64(exponent)), nil)
	threshold := new(big.Int).Lsh(big.NewInt(1), uint(requiredBits))
	return space.Cmp(threshold) >= 0
}

func finitePositive(value float64) bool {
	return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0)
}
