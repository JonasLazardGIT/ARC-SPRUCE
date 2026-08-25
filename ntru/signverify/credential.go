package signverify

import (
	"errors"
	"fmt"
	"math/big"

	"arc-spruce.invalid/artifact/ntru"
	"arc-spruce.invalid/artifact/ntru/artifact"
)

// VerifyCredentialPreimage checks the exact short preimage retained by a
// credential: s2 - h*s1 = target modulo q, the protocol infinity bound, and
// the NTRU norm predicate. The target and public row are independent trusted
// inputs; neither is taken from a signature bundle.
func VerifyCredentialPreimage(system artifact.SystemParams, public, s1, s2, target []int64) error {
	params, err := protocolParams(system)
	if err != nil {
		return err
	}
	for name, coefficients := range map[string][]int64{
		"public": public, "s1": s1, "s2": s2, "target": target,
	} {
		if len(coefficients) != params.N {
			return fmt.Errorf("NTRU credential %s length=%d want N=%d", name, len(coefficients), params.N)
		}
		if err := validateCenteredCoefficients(name, coefficients, params.Q); err != nil {
			return err
		}
	}
	if maximum := max(coefficientLInf(s1), coefficientLInf(s2)); uint64(maximum) > system.Beta {
		return fmt.Errorf("signature coefficient maximum %d exceeds beta=%d", maximum, system.Beta)
	}

	hTimesS1, err := ntru.ConvolveModQ(ntru.Int64ToModQPoly(s1, params), ntru.Int64ToModQPoly(public, params), params)
	if err != nil {
		return err
	}
	left := ntru.Int64ToModQPoly(s2, params).Sub(hTimesS1)
	want := ntru.Int64ToModQPoly(target, params)
	for index := 0; index < params.N; index++ {
		if new(big.Int).Mod(left.Coeffs[index], params.Q).Cmp(new(big.Int).Mod(want.Coeffs[index], params.Q)) != 0 {
			return errors.New("credential preimage congruence check failed")
		}
	}
	if _, accepted := ntru.CredentialNorm(s1, s2, params); !accepted {
		return errors.New("credential preimage norm check failed")
	}
	return nil
}

func validateCenteredCoefficients(name string, coefficients []int64, modulus *big.Int) error {
	half := new(big.Int).Rsh(new(big.Int).Set(modulus), 1)
	for index, coefficient := range coefficients {
		magnitude := new(big.Int).Abs(big.NewInt(coefficient))
		if magnitude.Cmp(half) > 0 {
			return fmt.Errorf("NTRU credential %s[%d]=%d is outside the centered modulus interval", name, index, coefficient)
		}
	}
	return nil
}
