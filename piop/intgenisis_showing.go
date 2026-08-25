package piop

import (
	"fmt"
	"reflect"

	"arc-spruce.invalid/artifact/credential"
	swDomain "arc-spruce.invalid/artifact/internal/domain"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const intGenISISShowingLayout = "intgenisis-showing-hidden-nonce-prf-trace"

// The public-linear mu_sig and x0 terms are substituted into the projected
// signature aggregate. The nonlinear x1/Z inverse relation continues to
// consume independently committed hats.
const intGenISISLinearHatSourceMuX0AggregateFused = "mu_x0_aggregate_fused"

// IntGenISISShowingPreparedContext stores public, transcript-independent
// state that can be reused across multiple showing proofs for the same public
// parameters and options. It is an optimization artifact only; verifiers never
// need it.
type IntGenISISShowingPreparedContext struct {
	pub            publicInputs
	opts           proofConfig
	ringQ          *ring.Ring
	omega          []uint64
	domainPoints   []uint64
	preparedDomain *swDomain.Prepared
	publicBinding  []byte
	pcsNCols       int
	prfKeyLength   int

	// retainedReplay is the witness-independent replay plan. It owns
	// the input-trace IR and all public transform tables used by both semantic
	// metadata construction and semantic-Q evaluation.  The prepared context
	// is the lifetime/binding boundary, so repeated proofs never rebuild it.
	retainedReplay *intGenISISShowingReplayConfig
}

func (ctx *IntGenISISShowingPreparedContext) retainedReplayForLayout(layout rowLayout) (*intGenISISShowingReplayConfig, error) {
	if ctx == nil || ctx.retainedReplay == nil {
		return nil, fmt.Errorf("prepared IntGenISIS showing replay is incomplete")
	}
	if layout.IntGenISISShowing == nil || !reflect.DeepEqual(ctx.retainedReplay.Layout, *layout.IntGenISISShowing) {
		return nil, fmt.Errorf("prepared IntGenISIS showing replay layout mismatch")
	}
	return ctx.retainedReplay, nil
}

func (ctx *IntGenISISShowingPreparedContext) retainedReplayConfig() *intGenISISShowingReplayConfig {
	if ctx == nil {
		return nil
	}
	return ctx.retainedReplay
}

func rejectIntGenISISUnsupportedDegreeCappedModes(opts proofConfig) error {
	if opts.IntGenISISMSECompression > 1 {
		return fmt.Errorf("retained IntGenISIS showing does not support raw M/s/e compression level %d without a degree-capped decode/membership backend", opts.IntGenISISMSECompression)
	}
	return nil
}

func (wit *coeffNativeShowingWitness) ValidateIntGenISIS(ringN int, pub publicInputs) error {
	if wit == nil {
		return fmt.Errorf("nil IntGenISIS showing witness")
	}
	if len(wit.Sig) == 0 {
		return fmt.Errorf("missing signature preimage rows")
	}
	if wit.M == nil {
		return fmt.Errorf("missing semantic message M row")
	}
	if wit.MAttr == nil {
		return fmt.Errorf("missing semantic message m row")
	}
	if wit.K == nil {
		return fmt.Errorf("missing semantic message k row")
	}
	if len(wit.S) == 0 {
		return fmt.Errorf("missing commitment secret s rows")
	}
	if len(wit.E) == 0 {
		return fmt.Errorf("missing commitment error e rows")
	}
	if len(wit.MuSig) != 1 {
		return fmt.Errorf("mu_sig rows=%d want 1", len(wit.MuSig))
	}
	x0Len, err := intGenISISX0LenFromPublic(pub)
	if err != nil {
		return err
	}
	if len(wit.X0) != x0Len {
		return fmt.Errorf("x0 rows=%d want %d", len(wit.X0), x0Len)
	}
	if wit.X1 == nil {
		return fmt.Errorf("missing x1 row")
	}
	if wit.Z == nil {
		return fmt.Errorf("missing Z row")
	}
	if wit.Nonce >= 16 {
		return fmt.Errorf("nonce=%d outside [0,16)", wit.Nonce)
	}
	recomposed := uint64(0)
	for i, bit := range wit.NonceBits {
		if bit > 1 {
			return fmt.Errorf("nonce bit %d=%d is not Boolean", i, bit)
		}
		recomposed += bit << i
	}
	if recomposed != wit.Nonce {
		return fmt.Errorf("nonce=%d does not match bit decomposition=%d", wit.Nonce, recomposed)
	}
	if pub.HashInputBound != credential.IntGenISISHashInputBound {
		return fmt.Errorf("hash_input_bound=%d want %d", pub.HashInputBound, credential.IntGenISISHashInputBound)
	}
	if len(pub.A) > 0 && len(pub.A[0]) > 0 && len(wit.Sig) != len(pub.A[0]) {
		return fmt.Errorf("signature preimage rows=%d want %d", len(wit.Sig), len(pub.A[0]))
	}
	if len(pub.CM) > 0 && len(pub.CM[0]) > 0 && len(wit.S) > 0 && len(wit.MuSig) > 0 {
		if len(pub.CM[0]) != 1 {
			return fmt.Errorf("C_M cols=%d want ell_M=1", len(pub.CM[0]))
		}
	}
	check := func(name string, rows []*ring.Poly) error {
		for i, p := range rows {
			if p == nil || len(p.Coeffs) == 0 {
				return fmt.Errorf("nil %s row %d", name, i)
			}
			if ringN > 0 && len(p.Coeffs[0]) != ringN {
				return fmt.Errorf("%s row %d width=%d want ringN=%d", name, i, len(p.Coeffs[0]), ringN)
			}
		}
		return nil
	}
	if err := check("sig", wit.Sig); err != nil {
		return err
	}
	if err := check("M", []*ring.Poly{wit.M}); err != nil {
		return err
	}
	if err := check("m", []*ring.Poly{wit.MAttr}); err != nil {
		return err
	}
	if err := check("k", []*ring.Poly{wit.K}); err != nil {
		return err
	}
	if err := check("s", wit.S); err != nil {
		return err
	}
	if err := check("e", wit.E); err != nil {
		return err
	}
	if err := check("mu_sig", wit.MuSig); err != nil {
		return err
	}
	if err := check("x0", wit.X0); err != nil {
		return err
	}
	if err := check("x1", []*ring.Poly{wit.X1}); err != nil {
		return err
	}
	if err := check("Z", []*ring.Poly{wit.Z}); err != nil {
		return err
	}
	if wit.PackedNCols <= 0 {
		return fmt.Errorf("invalid packed ncols=%d", wit.PackedNCols)
	}
	return nil
}
