package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
)

func protocolUsesWorkFactor(opts proofConfig) bool {
	profile, err := profileForOpts(opts)
	return err == nil && profile.SecurityMode == string(credential.SecurityModeQueryWorkFactor)
}

// validateProtocolWidths requires the exact manifest-selected widths.
func validateProtocolWidths(opts proofConfig) error {
	profile, err := profileForOpts(opts)
	if err != nil {
		return err
	}
	tuning := profile.Showing
	if opts.Phase == "issuance" {
		tuning = profile.Issuance
	}
	for name, bits := range map[string]int{
		"FSOutputBits": opts.FSOutputBits, "FSCollisionBits": opts.FSCollisionBits,
		"DECSCollisionBits": opts.DECSCollisionBits, "DECSHashBits": opts.DECSHashBits,
		"DECSTapeBits": opts.DECSTapeBits, "SaltBits": opts.SaltBits,
	} {
		if bits <= 0 || bits%8 != 0 {
			return fmt.Errorf("%s=%d must be positive and byte-aligned", name, bits)
		}
	}
	if opts.FSOutputBits != tuning.FSOutputBits || opts.FSCollisionBits != tuning.FSCollisionBits ||
		opts.DECSCollisionBits != tuning.DECSCollisionBits || opts.DECSHashBits != tuning.DECSHashBits ||
		opts.DECSTapeBits != tuning.DECSTapeBits || opts.SaltBits != tuning.SaltBits {
		return fmt.Errorf("PIOP: cryptographic widths do not match profile %q %s tuning", profile.ID, opts.Phase)
	}
	_, err = resolveFSOutputBits(opts)
	return err
}

func validateProtocolSoundnessBudget(opts proofConfig, sb soundnessBudget) error {
	profile, err := profileForOpts(opts)
	if err != nil {
		return err
	}
	if profile.SecurityMode != string(credential.SecurityModeQueryWorkFactor) {
		for i, bits := range sb.NativeAlgebraicBits {
			if bits+1e-9 < profile.TargetTheoremBits {
				return fmt.Errorf("profile %q native algebraic branch %d=%g bits want at least %g", profile.ID, i, bits, profile.TargetTheoremBits)
			}
		}
		return nil
	}
	if sb.CollisionSpaceBits/2 < 128 {
		return fmt.Errorf("WF128 collision work factor=%d bits want at least 128", sb.CollisionSpaceBits/2)
	}
	for i, bits := range sb.NativeAlgebraicBits {
		if bits < 128 {
			return fmt.Errorf("WF128 native algebraic branch %d=%g bits want at least 128", i, bits)
		}
	}
	if sb.DECSTapeBits < 136 {
		return fmt.Errorf("WF128 tape/ZK gate=%d bits want at least 136", sb.DECSTapeBits)
	}
	return nil
}
