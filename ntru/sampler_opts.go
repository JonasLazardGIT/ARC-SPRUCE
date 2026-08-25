package ntru

import (
	"io"
	"math"
)

const (
	antragAlpha           = 1.25
	antragSlack           = 1.042
	antragSigmaScale      = 1.0
	antragReduceIters     = 64
	defaultResidualFactor = 4.0
)

type samplerOptions struct {
	Entropy    io.Reader // sampler-local randomness source; nil selects crypto/rand.Reader
	Prec       uint      // floating precision for embedding/big.Float
	SigmaScale float64   // multiplier >= 1.0 applied to sqrt(diag(D)) per slot
	// C-style parameters (from antrag param.h / gen headers)
	Alpha         float64 // ANTRAG_ALPHA
	RSquare       float64 // R_SQUARE
	Slack         float64 // ANTRAG_SLACK
	UseLog3Cross  bool    // include log3 cross-terms in check_norm
	MaxSignTrials int     // max trials in SignC (default 128)
	ReduceIters   int     // extra Babai reduction iterations before C-sign
	ResidualLInf  float64 // optional L∞ cap on center(h*s1 + c1); <=0 disables
}

func (opts *samplerOptions) applyDefaults(par Params) {
	if opts.RSquare <= 0 {
		opts.RSquare = referenceRSquare()
	}
	if opts.Alpha <= 0 {
		opts.Alpha = antragAlpha
	}
	if opts.Slack <= 0 {
		opts.Slack = antragSlack
	}
	if opts.SigmaScale <= 0 {
		opts.SigmaScale = antragSigmaScale
	}
	if opts.ReduceIters <= 0 {
		opts.ReduceIters = antragReduceIters
	}
	if opts.ResidualLInf < 0 {
		opts.ResidualLInf = 0
	}
	if opts.ResidualLInf == 0 {
		qf := float64(par.Q.Uint64())
		sigma := math.Sqrt(opts.RSquare * opts.Alpha * opts.Alpha * qf)
		opts.ResidualLInf = defaultResidualFactor * opts.Slack * sigma
	}
}
